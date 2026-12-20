# QUIC transport

Language for QUIC transport behavior and the fork's transmission work.

## Language

**QUIC packet**: A QUIC protocol unit; protected data and handshake packets carry frames and a packet number, while Retry and Version Negotiation have different formats. Several QUIC packets can share a UDP datagram.

**UDP datagram**: A single UDP payload sent to a network destination. Distinguish it from an application DATAGRAM message and from a batch of UDP datagrams.

**Application DATAGRAM message**: Unreliable application data carried by a QUIC DATAGRAM frame. Its admission for sending does not guarantee delivery to the peer.

**Application goodput**: Unique useful application content delivered over a declared time interval, excluding protocol overhead, repair redundancy and repeated delivery. A transport acknowledgment or local send admission does not establish application acceptance; the application must define its useful-delivery boundary.

**Send batch**: One or more UDP datagrams grouped for a single submission to the socket-writing path. A batch is not a packet-number space or an application delivery guarantee.

**Local send capacity**: Room for additional outgoing work waiting for the socket writer. This is distinct from peer flow-control credit, congestion allowance, and application credit.

**Local send admission**: Acceptance of outgoing datagrams into the endpoint's bounded send ownership, reserving the resources needed to resolve them. It is distinct from native transmission, transport delivery and the endpoint write grant over a socket.

**Packet registration**: Recording a constructed outgoing QUIC packet in the transport's recovery accounting. Registration, socket-write completion, and acknowledgment by the peer are distinct events.

**Registration prefix**: The set of packet registrations up to one point in a connection's send order, spanning its packet-number spaces.

**Eligible-send frontier**: The latest ACK-eliciting non-path transmission defining Reno's recovery frontier, including all registrations preceding it. MTU probes participate; trailing excluded registrations are beyond the frontier.

**Reno cutback**: A congestion-window reduction accepted for a flight of transmissions. Further congestion feedback from that flight can support the same cutback without causing another reduction.

**Spurious-loss receipt**: An admitted acknowledgment of a transmission previously declared lost. It confirms the transmission arrived, without reversing congestion history or retransmission actions. An unexpired receipt corrects the public loss counters.

**Adaptive application loss policy**: Path-local recovery classification trained only by surviving ordinary application-loss receipts. It suppresses application packet-distance loss and permits one fresh-send-gated time-threshold increase per ACK, capped at 2 RTT; Initial and Handshake keep their defaults. Greater reordering tolerance can delay genuine loss. See [ADR 0013](docs/adr/0013-adaptive-loss-thresholds.md).

**Reno undo candidate**: The saved state of the latest Reno cutback, eligible for restoration only when surviving receipts resolve every supporting loss and congestion or lifecycle changes have not invalidated it.

**Transport delivery**: Receipt of transmitted data confirmed by the peer transport's acknowledgment. It does not establish that the receiving application has consumed, verified or published useful content.

**Application-limited delivery sample**: A delivery-rate observation covering a period when the sender lacked enough eligible data to fully exercise the path. A low observed rate during that period does not establish a low path capacity.

**Packet-timed round**: A round of transport feedback whose progress is determined by acknowledgments of transmissions from a recorded boundary. It is distinct from a fixed interval of wall-clock time.

**Delivery snapshot**: The delivery-accounting state associated with an outgoing packet, used with later acknowledgment feedback to measure transport delivery over an interval. It is distinct from the packet's application payload and from a socket-write completion record.

**Send quantum**: The amount of traffic a pacing decision permits to leave together before another pacing opportunity. It is distinct from the congestion window and from a socket API's maximum batch or segmentation capacity.

**Matched Reno**: The Reno reference run paired with a candidate controller's run under the same workload demand, emulator schedule and seed. Matching is of conditions, not achieved throughput; a loss-starved Reno remains the matched reference, and unequal utilization is reported as context rather than removing the comparison.

**Handshake MTU fallback**: Reduction of the handshake packetization budget to 1200 bytes, and the lowered state that follows, whatever triggered it. It applies only when `InitialPacketSize` is unset; an explicit size is a floor that it never lowers. Its two triggers stay distinct. An eligible local message-size failure before handshake confirmation is direct evidence that the local network stack refused the send. A second Initial or Handshake probe timeout before handshake completion, counted per path generation, is an inference that the path might silently drop larger UDP datagrams; ordinary loss can also cause two timeouts. Handshake completion can precede confirmation, so the timeout trigger's window closes first.

**Path MTU settled signal**: The connection's one-time report, through `PathMTUSettledV1`, that path MTU discovery is over on its first path: the search concluded, discovery will not run there, the connection left that path, or the connection ended. It means the search is over, not that the path will keep that size. A later path change resets the DATAGRAM limit to the initial packet size and discovery runs again, without a new signal.

**Packet ceiling**: The largest UDP payload a Transport will advertise, search for and read. It's a property of the endpoint, not a promise about the path, and the default is the standard size.

**Effective ceiling**: The smaller of a connection's packet ceiling and its peer's advertised maximum UDP payload size. A connection whose effective ceiling is above the standard size is **jumbo-active**, which describes what was negotiated, not whether a jumbo packet was ever delivered.

**Path generation**: An identity for the connection's current path epoch that distinguishes current feedback from feedback belonging to an earlier path. It does not create a new packet-number space.

**Candidate path**: A local and remote address pair being considered for use before it becomes the connection's active path.

**Path validation attempt**: A bounded effort to establish that a candidate path can carry QUIC traffic. Establishing peer reachability and establishing the minimum usable datagram size can require separate stages within that effort.

**Reachability validation**: Evidence, from a response to an unpredictable challenge, that the peer received traffic sent on the challenged path. It does not by itself establish support for QUIC's minimum datagram size.

**Minimum path MTU validation**: Evidence from a response to a challenge carried in a UDP datagram of at least 1200 bytes that the path supports QUIC's minimum datagram size. It is distinct from discovering the largest usable path MTU.

**Packet emission**: The sequence that turns eligible protocol work into constructed packets, recovery registration and an owned handoff to a network send path. It does not imply rollback of protocol state after a local write failure.

**Incoming datagram storage**: The bytes backing a received UDP datagram. Several QUIC packet views can share those bytes while processing or awaiting decryption.

**Retained QUIC packet view**: A received QUIC packet kept for later decryption or replay; it remains distinct from the whole datagram whose bytes it shares.

**HTTP/3 exchange**: One request attempt and its response, including any overlapping request upload and response consumption. Receiving response headers does not by itself finish an exchange.

**Idle pooled HTTP/3 connection**: A reusable HTTP/3 connection with no active exchanges. A connection carrying an unfinished response or request upload is not idle.

**Coalesced receive**: A single socket read that delivers several consecutive equal-sized UDP datagrams from the same sender in one buffer, which the transport must split back into individual UDP datagrams before packet processing. It is distinct from several QUIC packets sharing one UDP datagram, and from a receive batch of separately delivered datagrams.

**Receive batch**: One or more separately delivered UDP datagrams collected in a single submission from the socket-reading path. Each member is a complete UDP datagram; a member may itself be a coalesced receive.

**Segmented send**: A single socket submission carrying a payload that the network stack splits into several equal-sized UDP datagrams before transmission. It is distinct from a send batch of separately submitted datagrams and from several QUIC packets sharing one UDP datagram.

**Reliable stream prefix**: The initial range of stream bytes that a partial stream reset still requires the receiver to be able to read before observing that reset. Local cancellation can abandon reading that range.

**External packet-I/O binding**: An explicit association between one transport, its exact supplied packet resource and the optimized operations its owner permits. It is distinct from discovering native support or acquiring responsibility for closing the resource.

**Receive-format permission**: Authority from a packet resource's owner to enable reads containing coalesced UDP datagrams during a controlled use interval. It does not itself guarantee that the socket can later be returned as an ordinary raw socket.

**Managed packet endpoint**: A reusable packet resource that preserves ordinary datagram behavior across transport-use intervals while retaining responsibility for its underlying socket and receive format.

**Packet-I/O lease**: The exclusive per-attempt packet resource borrowed from a managed packet endpoint. Ending the lease releases that interval; ending the parent endpoint ends the underlying resource.

**Fixed-peer transport**: A transport whose permitted remote endpoint is fixed before packet processing and remains fixed for its lifetime. The address restriction is distinct from authenticating the peer's identity.

**ECN metadata path**: The transport-preserved mapping between IP-level Explicit Congestion Notification bits on a UDP datagram and the QUIC packet's received ECN value or outgoing mark. Socket support alone does not establish an ECN metadata path.

**Managed ECN capability**: A managed endpoint's proven ability to receive ECN-marked datagrams and apply outgoing ECN marks through an exclusive lease while keeping native socket authority private.

**Platform ECN qualification**: Native evidence that one platform preserves a managed ECN capability across every address family admitted by the tested socket, ordinary and batched sends, peer filtering, fallback, lease reuse and terminal cleanup. A platform without a native metadata path remains unqualified rather than inheriting another platform's result.

**Path ECN validation**: Evidence from sent markings and peer feedback that a network path preserves usable ECN signaling. It is distinct from platform ECN qualification and does not establish which congestion response is appropriate.

**Validated CE feedback**: An accepted increase in the peer’s cumulative Congestion Experienced count for an identified feedback interval. It reports congestion on received packets, not packet loss, and does not identify which individual acknowledged packets were marked.

**Outstanding delivery evidence**: Information about a transmission that may still receive its first transport acknowledgment. It can remain after the transmission no longer counts toward congestion-controlled flight.

**Pending local send bytes**: Outgoing datagram bytes reserved or handed to local sending work whose submission or disposal is not yet complete. They are distinct from bytes acknowledged by the peer and from bytes still queued inside the operating system or network device.

**CE response boundary**: The transmission boundary recorded when validated congestion-experienced feedback triggers a sending reduction. It suppresses repeated reductions for feedback anchored before that boundary without identifying which individual packet was marked.

**ECN counter fence**: A feedback boundary at which all previously marked transmissions are accounted for before validating marking on a new path. It separates cumulative-counter continuity from the new path's ECN capability.

**Controller bookkeeping**: Per-connection stores a congestion controller keeps about many earlier transmissions to drive its model, such as recovery outcomes and their indexes, delivery records and working scratch, held within declared capacity bounds. Its records can carry delivery snapshots and outstanding delivery evidence, which may also appear in other stores; it is distinct from retained application data and packet-tracking state.

**Retained application data**: Application content a connection still holds before its transport role ends, plus unread bytes of an opened or accepted complete received stream (`Data Recvd`) awaiting application draining after a qualifying remote close: data the sender keeps until the peer acknowledges it, stream data the receiver holds out of order or unread, and DATAGRAM payloads queued to send or awaiting the application. It is the content, not the storage holding it; a backing buffer can pin more memory than the content it carries.

**Packet-tracking state**: Per-packet metadata a connection keeps for loss recovery and acknowledgment, such as sent-packet records and received-packet ranges, whichever congestion controller is selected. Its lifetime is not limited to congestion-controlled flight, and payload its records reference is retained application data.

**Readiness exception**: An explicit operator decision that one raised readiness flag does not block an advancement decision, for one candidate revision, platform and cell, covering the recorded evidence it names at no more than a recorded magnitude; the flag stays raised in every report, and the exception neither carries over to another revision or platform nor pre-clears later measurements. It is *attributed* when it rests on a registered cause attribution and *unattributed* when the operator grants it without a completed attribution or remedy test; neither kind changes the readiness limit.

**Protocol path**: A route within one multipath QUIC connection identified by a wire path ID, with its own packet-number space and delivery conditions. Changing its local or remote address does not necessarily create a new protocol path.

**Tuple generation**: One period during which a protocol path uses a particular local and remote address pair. It distinguishes feedback about an earlier route from feedback about its replacement without changing the path's identity.

**Local send backpressure**: Inability to complete outgoing work within local capacity or time limits. It is distinct from evidence that the network path or peer has failed and does not itself establish whether a native transmission occurred.

**Endpoint write grant**: Exclusive permission to coordinate writes and write deadlines on a supplied packet endpoint until that permission is explicitly returned. It does not transfer ownership of closing the endpoint.

**Transport detachment**: The point at which a connection no longer depends on a particular transport and that transport can no longer act on the connection's behalf or destroy it. It is distinct from path retirement and from return of an endpoint's write grant.
