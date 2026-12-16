package ackhandler

import (
	"container/heap"
	"maps"
	"math"
	"math/bits"
	"time"
	"unsafe"

	"github.com/GridCastIO/quicquic-go/internal/congestion"
	"github.com/GridCastIO/quicquic-go/internal/monotime"
	"github.com/GridCastIO/quicquic-go/internal/protocol"
)

// deliverySampler is used only by the private rich dispatcher. Recovery owns
// frames and flight; this state owns only copied delivery evidence.
type deliverySampler struct {
	timingGeneration          uint64
	delivered, lost           uint64
	deliveredTime, sendOrigin monotime.Time
	outstanding               protocol.ByteCount
	minimumRTT                time.Duration
	retained                  map[congestionPacketKey]*retainedDelivery
	order                     retainedDeliveryHeap
	expiry                    retainedExpiryHeap
	covered                   *retainedDelivery // root of the (space, packet number) index
	evicted, expired, missing uint64
	limitedUntil              uint64
	limited, stop             congestion.SendLimitation
	applicationExhausted      bool
	evidenceLost              bool
	nextExpiry                monotime.Time
	originlessRegistrations   bool
	// timingFenced is set from a timing fence until a fresh origin. Restoring
	// that origin fences timing only; it never starts a new delivery generation.
	timingFenced bool
}

const (
	maxDeliveryLive     = 25000
	maxDeliveryRetained = 4096
)

type deliveryRetirement uint8

const (
	deliveryRetiredLoss deliveryRetirement = iota
	deliveryRetiredPTO
)

type retainedDelivery struct {
	packet             congestion.PacketInfo
	key                congestionPacketKey
	expires            monotime.Time
	index, expiryIndex int
	left, right        *retainedDelivery
	height             int8
}
type retainedDeliveryHeap []*retainedDelivery

func (q retainedDeliveryHeap) Len() int           { return len(q) }
func (q retainedDeliveryHeap) Less(i, j int) bool { return q[i].packet.Ordinal < q[j].packet.Ordinal }

func (q retainedDeliveryHeap) Swap(i, j int) {
	q[i], q[j] = q[j], q[i]
	q[i].index = i
	q[j].index = j
}

func (q *retainedDeliveryHeap) Push(v any) {
	r := v.(*retainedDelivery)
	r.index = len(*q)
	*q = append(*q, r)
}

func (q *retainedDeliveryHeap) Pop() any {
	a := *q
	r := a[len(a)-1]
	a[len(a)-1] = nil
	*q = a[:len(a)-1]
	return r
}

func (s *deliverySampler) dispose(p congestion.PacketInfo) {
	if p.AckEliciting && !p.PathProbe {
		s.outstanding -= p.Length
	}
}

func (d *congestionDispatch) removeRetained(key congestionPacketKey, dispose bool) {
	r := d.sampler.retained[key]
	if r == nil {
		return
	}
	if dispose {
		d.recovery.missing(r.packet.Ordinal)
		d.sampler.dispose(r.packet)
	}
	countNodes(2 * bits.Len(uint(len(d.sampler.order)))) // ordinal heap removal, charged at its sift bound
	heap.Remove(&d.sampler.order, r.index)
	d.sampler.expiry.remove(r.expiryIndex)
	d.sampler.covered = retainedDelete(d.sampler.covered, key)
	delete(d.sampler.retained, key)
	if len(d.sampler.retained) == 0 {
		d.sampler.nextExpiry = 0
	}
}

func (d *congestionDispatch) retire(key congestionPacketKey, now monotime.Time, pto time.Duration, reason deliveryRetirement) {
	p, ok := d.packets.take(key)
	if !ok {
		return
	}
	if !p.AckEliciting || p.PathProbe {
		return
	}
	d.expire(now)
	s := &d.sampler
	if _, retained := d.deliveryUse(); retained >= maxDeliveryRetained {
		s.evicted++
		s.evidenceLost = true
		if len(s.order) == 0 {
			// The ceiling is shared; another context's records are not ours to evict.
			d.recovery.missing(p.Ordinal)
			d.sampler.dispose(p)
			return
		}
		old := s.order[0].packet
		d.removeRetained(congestionKey(old.EncryptionLevel, old.PacketNumber), true)
	}
	if s.retained == nil {
		s.retained = make(map[congestionPacketKey]*retainedDelivery)
		// Contexts sharing the allowance grow on demand rather than each
		// reserving all of it.
		if d.root == nil {
			s.order = make(retainedDeliveryHeap, 0, maxDeliveryRetained)
			s.expiry = make(retainedExpiryHeap, 0, maxDeliveryRetained)
		}
	}
	d.reserveRetained()
	// Clamp before multiplication, including unusual restored PTO estimates.
	ttl := 3 * min(max(pto, 0), 10*time.Second)
	p.Retirement = congestion.DeliveryLost
	if reason == deliveryRetiredPTO {
		p.Retirement = congestion.DeliveryPTO
	}
	r := &retainedDelivery{packet: p, key: key, expires: now.Add(ttl)}
	s.retained[key] = r
	heap.Push(&s.order, r)
	s.expiry.push(r)
	s.covered = retainedInsert(s.covered, r)
	if s.nextExpiry.IsZero() || r.expires.Before(s.nextExpiry) {
		s.nextExpiry = r.expires
	}
}

// expire keeps the exposed deadline's existing behavior: a deadline left stale
// by ACK or disposal of the earliest record still fires, then advances to the
// earliest remaining expiry.
func (d *congestionDispatch) expire(now monotime.Time) {
	if d.sampler.nextExpiry.IsZero() || now.Before(d.sampler.nextExpiry) {
		return
	}
	prior := beginServiceWork(serviceRetainedExpiry)
	var next monotime.Time
	for {
		expires, ok := d.sampler.expiry.earliest()
		if !ok {
			break
		}
		countInspected()
		if expires.After(now) {
			countFailed()
			next = expires
			break
		}
		d.removeRetained(d.sampler.expiry[0].key, true)
		d.sampler.expired++
		d.sampler.evidenceLost = true
	}
	d.sampler.nextExpiry = next
	endServiceWork(prior)
}

// A rich root and its paths share one context's delivery allowance: the
// occupancy ceilings above, and backing storage within a quarter of them for
// allocation slack. Before a context grows a store past the allowance, its
// peers give back the capacity they hold beyond their records.
const (
	deliveryRecordAllowance   = maxDeliveryLive + maxDeliveryLive/4
	deliveryRetainedAllowance = maxDeliveryRetained + maxDeliveryRetained/4
)

// eachPeer visits the other contexts sharing d's allowance.
func (d *congestionDispatch) eachPeer(fn func(*congestionDispatch)) {
	if p := d.root.congestionEvents; p != nil && p != d {
		fn(p)
	}
	for _, path := range d.root.paths {
		if p := path.congestionEvents; p != nil && p != d {
			fn(p)
		}
	}
}

// deliveryHeadroom is the growth room a store keeps beyond n records, so a
// context that resumes growing after peer reclamation does not reallocate on
// every registration.
func deliveryHeadroom(n int) int { return n/4 + minDeliverySlots }

// reserveRecord makes room for one new live record. It grows into unused
// allowance first. Only when that is short do peers give back capacity beyond
// their records and headroom, and only if that is still short, beyond their
// records. Live occupancy is below the shared ceiling, so room always remains.
func (d *congestionDispatch) reserveRecord() {
	if d.root == nil || !d.packets.slabFull() {
		return
	}
	n := len(d.packets.recs)
	size := max(minDeliverySlots, 2*cap(d.packets.recs))
	peers := d.peerRecordCapacity()
	if size+peers > deliveryRecordAllowance {
		for _, headroom := range [...]bool{true, false} {
			if deliveryRecordAllowance-peers >= n+deliveryHeadroom(n) || (!headroom && deliveryRecordAllowance-peers > n) {
				break
			}
			d.eachPeer(func(p *congestionDispatch) {
				spare := 0
				if headroom {
					spare = deliveryHeadroom(p.packets.len())
				}
				p.packets.compact(spare)
			})
			peers = d.peerRecordCapacity()
		}
		size = min(size, deliveryRecordAllowance-peers)
	}
	d.packets.growSlab(size)
}

func (d *congestionDispatch) peerRecordCapacity() int {
	peers := 0
	d.eachPeer(func(p *congestionDispatch) { peers += cap(p.packets.recs) })
	return peers
}

// reserveRetained makes room for one new retained record, as reserveRecord does.
func (d *congestionDispatch) reserveRetained() {
	s := &d.sampler
	if d.root == nil || len(s.order) < cap(s.order) {
		return
	}
	n := len(s.order)
	size := max(minDeliverySlots, 2*cap(s.order))
	peers := d.peerRetainedCapacity()
	if size+peers > deliveryRetainedAllowance {
		for _, headroom := range [...]bool{true, false} {
			if deliveryRetainedAllowance-peers >= n+deliveryHeadroom(n) || (!headroom && deliveryRetainedAllowance-peers > n) {
				break
			}
			d.eachPeer(func(p *congestionDispatch) {
				spare := 0
				if headroom {
					spare = deliveryHeadroom(len(p.sampler.order))
				}
				p.sampler.compactRetained(spare)
			})
			peers = d.peerRetainedCapacity()
		}
		size = min(size, deliveryRetainedAllowance-peers)
	}
	order, expiry := make(retainedDeliveryHeap, n, size), make(retainedExpiryHeap, len(s.expiry), size)
	copy(order, s.order)
	copy(expiry, s.expiry)
	s.order, s.expiry = order, expiry
}

func (d *congestionDispatch) peerRetainedCapacity() int {
	peers := 0
	d.eachPeer(func(p *congestionDispatch) { peers += cap(p.sampler.order) })
	return peers
}

// compactRetained gives back retained capacity beyond the records and the
// given spare room. Records keep their heap positions; only backing storage is
// replaced.
func (s *deliverySampler) compactRetained(spare int) {
	n := len(s.order)
	if n == 0 && spare == 0 {
		s.retained, s.order, s.expiry = nil, nil, nil
		return
	}
	if cap(s.order) <= n+spare {
		return
	}
	order, expiry := make(retainedDeliveryHeap, n, n+spare), make(retainedExpiryHeap, n, n+spare)
	copy(order, s.order)
	copy(expiry, s.expiry)
	s.order, s.expiry = order, expiry
	retained := make(map[congestionPacketKey]*retainedDelivery, n)
	maps.Copy(retained, s.retained)
	s.retained = retained
}

// scratchOwner holds the feedback buffer d's events use. A rich root and its
// paths share the root's, within the one scratch allowance. Sharing relies on
// feedback events being synchronous: no context's event begins while another
// context of the same root is inside one.
func (d *congestionDispatch) scratchOwner() *congestionDispatch {
	if d.root != nil && d.root.congestionEvents != nil {
		return d.root.congestionEvents
	}
	return d
}

// growScratch replaces the shared feedback buffer with one that holds this many
// records, doubling up to the scratch allowance. Between events a sharing
// context's feedback slices may still alias the old buffer, so they are dropped
// here: a superseded buffer never stays referenced beside its replacement.
func (d *congestionDispatch) growScratch(needed int) {
	const allowance = maxDeliveryLive + maxDeliveryRetained
	o := d.scratchOwner()
	o.scratch = make([]congestion.PacketInfo, min(allowance, max(needed, 2*cap(o.scratch))))
	if d.root != nil {
		d.eachPeer(func(p *congestionDispatch) { p.event.Acked, p.event.Lost = nil, nil })
	}
}

func (d *congestionDispatch) scratchNeed() int { return d.packets.len() + len(d.sampler.retained) }

// deliveryUse is the live and retained record count under this context's
// ceiling: its own, or the sum over a rich root and its paths.
func (d *congestionDispatch) deliveryUse() (live, retained int) {
	if d.root == nil {
		return d.packets.len(), len(d.sampler.retained)
	}
	add := func(p *congestionDispatch) {
		if p != nil {
			live += p.packets.len()
			retained += len(p.sampler.retained)
		}
	}
	add(d.root.congestionEvents)
	for _, path := range d.root.paths {
		add(path.congestionEvents)
	}
	return live, retained
}

// DeliveryExpiry is independent of send permission and recovery's loss alarm.
// A root reports the earliest deadline of all its contexts.
func (h *sentPacketHandler) DeliveryExpiry() monotime.Time {
	var next monotime.Time
	if d := h.congestionEvents; d != nil {
		next = d.sampler.nextExpiry
	}
	if len(h.paths) == 0 {
		return next
	}
	for _, path := range h.paths {
		if d := path.congestionEvents; d != nil && !d.sampler.nextExpiry.IsZero() && (next.IsZero() || d.sampler.nextExpiry.Before(next)) {
			next = d.sampler.nextExpiry
		}
	}
	return next
}

func (h *sentPacketHandler) ExpireDelivery(now monotime.Time) {
	if d := h.congestionEvents; d != nil {
		d.expire(now)
	}
	if len(h.paths) == 0 {
		return
	}
	for _, path := range h.paths {
		if d := path.congestionEvents; d != nil {
			d.expire(now)
		}
	}
}

// CloseDelivery closes this context's delivery state and, on a root, every path's.
func (h *sentPacketHandler) CloseDelivery() {
	for _, path := range h.paths {
		path.CloseDelivery()
	}
	if b, ok := h.congestion.(*congestion.BBRSender); ok {
		b.Close()
	}
	h.congestionEvents = nil
	if h.bbrECN != nil {
		h.bbrECN.closed = true
		h.bbrECN.ranges, h.bbrECN.scratch = nil, nil
		h.bbrECN.path = nil
	}
}

// Close ends delivery tracking and releases all retained sent-packet records
// (including STREAM and RESET_STREAM frame handlers) across this context and
// all child paths after ordinary packet processing stops.
func (h *sentPacketHandler) Close() {
	for _, path := range h.paths {
		path.Close()
	}
	h.CloseDelivery()
	for _, ps := range []*packetNumberSpace{h.initialPackets, h.handshakePackets, h.appDataPackets} {
		if ps == nil {
			continue
		}
		for _, p := range ps.history.Packets() {
			p.Frames, p.StreamFrames = nil, nil
		}
		for _, p := range ps.history.PathProbes() {
			p.Frames, p.StreamFrames = nil, nil
		}
		ps.history.releaseRetained()
	}
	h.initialPackets, h.handshakePackets = nil, nil
	h.appDataPackets = newPacketNumberSpace(0, true)
	h.lostPackets.Reset()
	h.ackCarriers.reset()
	if h.ackFrequency != nil {
		h.ackFrequency.retired = nil
	}
	clear(h.ackedPackets)
	h.ackedPackets = nil
	h.alarm = alarmTimer{}
	h.numProbesToSend = 0
	h.ptoCount = 0
	h.bytesInFlight = 0
}

func (d *congestionDispatch) pendingBytes() protocol.ByteCount {
	if d.pending == nil {
		return -1 // unavailable authority cannot establish zero pending work
	}
	return d.pending()
}

func (h *sentPacketHandler) DeliveryIdle() bool {
	d := h.congestionEvents
	return d != nil && d.sampler.applicationExhausted && !d.sampler.evidenceLost && h.bytesInFlight == 0 && d.sampler.outstanding == 0 && d.pendingBytes() == 0
}

func (h *sentPacketHandler) DeliveryStats() congestion.DeliveryStats {
	d := h.congestionEvents
	if d == nil {
		return congestion.DeliveryStats{}
	}
	s := &d.sampler
	// A rich root counts the feedback buffer it shares with its paths once;
	// its paths hold none of their own.
	return congestion.DeliveryStats{
		OutcomeEntries: d.recovery.count, OutcomeEvicted: d.recovery.evicted,
		Live: d.packets.len(), Retained: len(s.retained), Outstanding: s.outstanding,
		RecordBytes: d.recovery.recordBytes() + uintptr(d.packets.len()+cap(d.scratch))*unsafe.Sizeof(congestion.PacketInfo{}) + uintptr(len(s.retained))*unsafe.Sizeof(retainedDelivery{}) + uintptr(cap(s.order)+cap(s.expiry))*unsafe.Sizeof((*retainedDelivery)(nil)),
		Evicted:     s.evicted, Expired: s.expired, Missing: s.missing, Stop: s.stop, Idle: h.DeliveryIdle(),
	}
}

// ObserveDeliveryStop records an opportunity's stop and any application
// exhaustion, which genuine idle requires, without establishing supply
// limitation: emission reports that once a supply gap costs sending time.
func (h *sentPacketHandler) ObserveDeliveryStop(reason congestion.SendLimitation) {
	d := h.congestionEvents
	if d == nil {
		return
	}
	d.sampler.stop = reason
	d.sampler.applicationExhausted = reason == congestion.SendApplicationLimited
}

func (h *sentPacketHandler) ObserveDeliveryLimitation(reason congestion.SendLimitation) {
	d := h.congestionEvents
	if d == nil {
		return
	}
	h.ObserveDeliveryStop(reason)
	s := &d.sampler
	if reason == congestion.SendApplicationLimited || reason == congestion.SendFlowControlLimited || reason == congestion.SendProbeRTTLimited {
		s.markLimited(reason)
	}
	if b, ok := h.congestion.(*congestion.BBRSender); ok {
		b.ObserveLimitation(reason)
	}
}

// Intentional probe limitation does not replace the observed supply reason;
// in particular it cannot manufacture or erase genuine application idle.
func (s *deliverySampler) markLimited(reason congestion.SendLimitation) {
	s.limitedUntil = addDelivery(s.delivered, uint64(max(s.outstanding, 1)))
	s.limited = reason
}

// activeLimitation is the marker a packet registered now carries, SendUnknown
// once delivery passes the boundary even though limited keeps the last reason.
func (s *deliverySampler) activeLimitation() congestion.SendLimitation {
	if s.limitedUntil != 0 && s.delivered <= s.limitedUntil {
		return s.limited
	}
	return congestion.SendUnknown
}

func addDelivery(a, b uint64) uint64 {
	if b > math.MaxUint64-a {
		return math.MaxUint64
	}
	return a + b
}

func deliveryRate(n uint64, interval time.Duration) uint64 {
	hi, lo := bits.Mul64(n, uint64(time.Second))
	if hi >= uint64(interval) {
		return math.MaxUint64
	}
	rate, _ := bits.Div64(hi, lo, uint64(interval))
	return rate
}

func (s *deliverySampler) sent(info *congestion.PacketInfo, prior, post protocol.ByteCount) {
	if !info.AckEliciting || info.PathProbe {
		return
	}
	if s.sendOrigin.IsZero() {
		s.originlessRegistrations = true
	}
	info.Delivery = congestion.DeliverySnapshot{
		Delivered: s.delivered, Lost: s.lost, DeliveredTime: s.deliveredTime, SendOrigin: s.sendOrigin,
		PriorInFlight: prior, PostInFlight: post, Outstanding: s.outstanding,
		Valid: info.Length > 0 && info.RegistrationValid && !s.sendOrigin.IsZero() && !s.deliveredTime.IsZero() && !info.SendTime.Before(s.sendOrigin),
	}
	info.Delivery.Limited = s.activeLimitation()
	s.outstanding += info.Length
	s.applicationExhausted = false
}

// contributesDelivery is shared by logical accounting and receipt-derived timing
// qualification. A receipt outside this numerator cannot supply its send bound.
func contributesDelivery(p congestion.PacketInfo, e *congestion.FeedbackEvent) bool {
	return p.AckEliciting && !p.PathProbe && p.PathGeneration == e.PathGeneration && p.SampleGeneration == e.SampleGeneration
}

func (s *deliverySampler) feedback(e *congestion.FeedbackEvent) {
	if e.Time.Before(s.deliveredTime) {
		e.RawRTT = 0
	}
	if e.RawRTT > 0 && (s.minimumRTT == 0 || e.RawRTT < s.minimumRTT) {
		s.minimumRTT = e.RawRTT
	}
	for _, p := range e.Lost {
		if p.PathGeneration == e.PathGeneration && p.SampleGeneration == e.SampleGeneration {
			s.lost = addDelivery(s.lost, uint64(p.Length))
		}
	}
	var anchor *congestion.PacketInfo
	deliveredBefore := s.delivered
	for i := range e.Acked {
		p := &e.Acked[i]
		if p.AckEliciting && !p.PathProbe {
			s.outstanding -= p.Length
		}
		if !contributesDelivery(*p, e) {
			continue
		}
		s.delivered = addDelivery(s.delivered, uint64(p.Length))
		if !p.MTUProbe && !p.TimingExcluded && p.TimingGeneration == s.timingGeneration && (anchor == nil || p.Ordinal > anchor.Ordinal) {
			anchor = p
		}
	}
	e.Delivery = congestion.DeliverySample{Delivered: s.delivered, Lost: s.lost, RawRTT: e.RawRTT}
	if anchor == nil {
		if s.delivered != deliveredBefore {
			s.deliveredTime = max(s.deliveredTime, e.Time)
		}
		return
	}
	e.Delivery.Ordinal = anchor.Ordinal
	d := anchor.Delivery
	interval := max(anchor.SendTime.Sub(d.SendOrigin), e.Time.Sub(d.DeliveredTime))
	e.Delivery.Interval, e.Delivery.Limited = interval, d.Limited
	if d.Valid && interval > 0 && interval >= s.minimumRTT && e.Time.After(anchor.SendTime) && !e.Time.Before(s.deliveredTime) && s.delivered >= d.Delivered && s.delivered < math.MaxUint64 {
		e.Delivery.BytesPerSecond = deliveryRate(s.delivered-d.Delivered, interval)
		e.Delivery.Valid = true
	}
	s.deliveredTime = max(s.deliveredTime, e.Time)
	if d.Valid {
		s.sendOrigin = max(s.sendOrigin, anchor.SendTime)
	}
}
