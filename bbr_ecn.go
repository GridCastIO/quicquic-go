package quic

import (
	"github.com/GridCastIO/quicquic-go/internal/ackhandler"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
)

// enableBBRECN binds the selected BBR controller to queue-drain and endpoint
// capability authority before packet registration.
func (e *packetEmission) enableBBRECN() {
	if e.bbr == nil {
		panic("BBR ECN requires local send ownership")
	}
	ackhandler.EnableBBRECN(*e.recovery, e.bbrECNAuthority(0, func() *bbrSendPolicy { return e.bbr }))
}

// bbrECNAuthority reports endpoint capability and, for the counter fence, the
// generation and old-generation drain of one policy's local credit.
func (e *packetEmission) bbrECNAuthority(id protocol.PathID, policy func() *bbrSendPolicy) func(bool) (uint64, bool, bool) {
	return func(drain bool) (uint64, bool, bool) {
		var capable bool
		if id != 0 && e.pathCredit != nil {
			// Even outside a send opportunity (e.g. close), use this member's
			// committed socket. A candidate probe cannot change it.
			if m := e.pathCredit.members[id]; m != nil {
				capable = e.pathCredit.targetECN(m.transport)
			}
		} else {
			capable = e.opportunityCapabilities().ECN
		}
		if !drain {
			return 0, false, capable
		}
		credit := policy().credit
		credit.mu.Lock()
		generation, drained := credit.generation, credit.pending == credit.current
		credit.mu.Unlock()
		return generation, drained, capable
	}
}
