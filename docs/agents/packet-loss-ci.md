# Deterministic packet-loss CI

After the [PR #144 investigation](https://github.com/the-sarge/quic-go-fast/blob/3db9121a2c91bce8acb7b6f871adfcaf51bc560b/docs/audits/issue-44-captured-loss/README.md), the operator approved deterministic loss cases for mandatory CI and opt-in random stress, preserving transport recovery and deadlines.

## Conditions

[Handshake loss tests](../../integrationtests/self/handshake_drop_test.go) exercise production QUIC recovery on a simulated network with a 5,000-byte payload, a 20 ms RTT and a two-minute deadline. Mandatory `TestHandshakeWithPacketLoss` cases cross five schedules with three directions (to client, to server, both), five TLS/Retry configurations and three speaking orders, yielding 225 cases per QUIC version. Each leaf identifies the direction, schedule, Retry setting, post-quantum setting, certificate-chain length and speaking order.

Count datagrams from one independently in each selected direction. Stop periodic loss after datagram 30. Require a successful handshake and the scenario's transfer assertions within the deadline. First-loss and initial-burst cases must observe a drop. A short exchange where neither side speaks can end before a later scheduled drop.

### Mandatory example schedules

| Schedule | Datagram decisions in the selected direction(s) |
| --- | --- |
| First loss | Drop datagram 1. |
| Initial burst | Drop datagrams 1, 2 and 3. |
| Periodic phase 1 | Drop 1, 4, 7, …, 28. |
| Periodic phase 2 | Drop 2, 5, 8, …, 29. |
| Periodic phase 3 | Drop 3, 6, 9, …, 30. |

### Optional stress

The three `drop 1/3 of packets` groups require `QUIC_GO_TEST_RANDOM_LOSS=1`. Use Bernoulli decisions only in the selected directions. The `both` case selects both directions. Each direction independently forwards the eleventh consecutive candidate for loss and resets its streak on any forward. Traffic in an unselected direction consumes no decision.

Keep the same matrix, success assertions, deadline and [failure diagnostics](packet-loss-diagnostics.md). A permitted random sequence can prevent completion. Preserve failed stress evidence without retrying to green. [Policy tests](../../integrationtests/self/handshake_loss_policy_test.go) exercise directional filtering, independent streaks and resets with controlled decisions. The subprocess check for the opt-in switch selects no leaf transfer.

## Captured loss regression

[TestHandshakeCapturedLoss](../../integrationtests/self/handshake_loss_capture_test.go) models the [captured missing-range mechanism for issue #44](../audits/issue-44-captured-loss/README.md) with a single connection, post-quantum TLS, a long certificate chain, no Retry and the client speaking first. Use the same payload, RTT and deadline. Packet numbers, exact datagram indices and frame boundaries may vary.

Use typed qlog snapshots taken before simulated socket enqueue. In this fixture GSO is unavailable. Sum ordered packet lengths per direction to match each datagram, including coalesced handshake packets. Fail on a mapping mismatch. Select the stream range containing byte 2508, suppress up to eight attempts at that range and drop repeated non-FIN data while permitting FIN-bearing probes. Suppress application ACKs unless the selected control releases them. Enforce the ten-consecutive-drop guard in every scenario.

### Required outcomes

- **ACK blackout** requires a stream deadline error at the deadline, exactly the contiguous prefix preceding the gap, receipt of a suffix and FIN, repeated attempts at the gap, no gap or application ACK receipt and PTO backoff.
- **Deliver gap** forwards the first transmission of the missing range. Verify that release and complete delivery despite receiving no application ACKs.
- **Restore ACKs** permits standalone ACK feedback. Each released datagram must contain a single ACK-only packet. Verify release, ACK receipt and retransmission of the missing range.
- **Delayed ACK feedback** applies the same ACK control after at least three PTOs. Verify the threshold was reached. To reproduce the short first DATA frame observed on Windows, write 1,136 bytes, call `synctest.Wait()` and then write the remainder.

All three successful controls require full payload equality and EOF before the deadline. The gap-delivery and immediate ACK controls change only the release rule. The examples cover the observed mechanism without promising recovery from arbitrary loss sequences.
