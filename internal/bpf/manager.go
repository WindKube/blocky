// Package bpf compiles, loads, and operates the blocky eBPF program.
package bpf

import (
	"errors"
	"fmt"
	"math"
	"sync"

	"blocky/internal/types"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/rs/zerolog"
)

// attachedLinks holds both TCX attachments for a single veth. The egress
// program filters outbound packets; the response program observes inbound
// DNS responses for IP→domain learning.
type attachedLinks struct {
	egress   link.Link // host-side veth INGRESS (= container outbound)
	response link.Link // host-side veth EGRESS  (= container inbound)
}

// Manager owns the loaded BPF programs + maps and a registry of per-ifindex links.
type Manager struct {
	log   zerolog.Logger
	objs  blockyBPFObjects
	mu    sync.Mutex
	links map[int]attachedLinks // ifindex -> attached pair

	policies *policyTable
	excl     exclusionTable

	pinDir   string
	restored []int // ifindexes whose pinned links New adopted

	events    chan types.FlowEvent
	resolved  chan DNSResolved
	reader    *ringbufReader
	resReader *dnsResolvedReader
}

// Options configure the loaded program. Zero values keep blocky.c's sizes.
type Options struct {
	CTMapSize uint32
	// PinDir (on bpffs) keeps the policy maps and the links across daemon
	// restarts: Close leaves the programs attached and New adopts them.
	// Empty: nothing is pinned and Close detaches everything.
	PinDir string
}

// New loads the BPF program. Caller must Close() it on shutdown.
func New(log zerolog.Logger, opts Options) (*Manager, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}
	if err := checkKernel(); err != nil {
		return nil, err
	}
	spec, err := loadBlockyBPF()
	if err != nil {
		return nil, fmt.Errorf("load BPF spec: %w", err)
	}
	if opts.CTMapSize > 0 {
		spec.Maps["ct"].MaxEntries = opts.CTMapSize
	}
	var objs blockyBPFObjects
	if opts.PinDir != "" {
		err = loadPinned(log, spec, &objs, opts.PinDir)
	} else {
		err = spec.LoadAndAssign(&objs, nil)
	}
	if err != nil {
		return nil, fmt.Errorf("load BPF objects: %w", err)
	}
	m := &Manager{
		log:      log,
		objs:     objs,
		links:    map[int]attachedLinks{},
		policies: newPolicyTable(log, objs.PolicyMeta, objs.PolicyExact, objs.PolicySuffix, objs.PolicyPorts, objs.PolicyResolvers, objs.PolicyInbound, objs.PolicyCidrs),
		events:   make(chan types.FlowEvent, 1024),
		resolved: make(chan DNSResolved, 1024),
		pinDir:   opts.PinDir,
	}
	if m.pinDir != "" {
		if err := m.restore(); err != nil {
			_ = objs.Close()
			return nil, err
		}
	}
	r, err := newRingbufReader(objs.Events, m.events, log)
	if err != nil {
		_ = objs.Close()
		return nil, fmt.Errorf("ringbuf reader: %w", err)
	}
	m.reader = r
	rr, err := newDNSResolvedReader(objs.DnsResolved, m.resolved, log)
	if err != nil {
		_ = r.Close()
		_ = objs.Close()
		return nil, fmt.Errorf("dns_resolved reader: %w", err)
	}
	m.resReader = rr
	return m, nil
}

// Events returns the receive side of the per-flow event channel.
func (m *Manager) Events() <-chan types.FlowEvent { return m.events }

// ResolvedNames returns the receive side of the DNS-response event channel —
// one item per A-record observed on UDP/53 responses to attached containers.
func (m *Manager) ResolvedNames() <-chan DNSResolved { return m.resolved }

// Restored returns the ifindexes whose links a previous daemon left pinned.
// The caller detaches those no container claims any more.
func (m *Manager) Restored() []int { return m.restored }

// Close closes maps, programs and links, and stops the ringbuf readers.
// Pinned links stay attached and keep enforcing until the next New adopts
// them; without a pin directory every link is detached.
func (m *Manager) Close() error {
	m.mu.Lock()
	for ifx, al := range m.links {
		if err := al.egress.Close(); err != nil {
			m.log.Error().Err(err).Int("ifindex", ifx).Msg("closing egress link failed during shutdown")
		}
		if err := al.response.Close(); err != nil {
			m.log.Error().Err(err).Int("ifindex", ifx).Msg("closing response link failed during shutdown")
		}
	}
	m.links = map[int]attachedLinks{}
	m.mu.Unlock()

	var firstErr error
	if m.reader != nil {
		if err := m.reader.Close(); err != nil {
			firstErr = err
		}
	}
	if m.resReader != nil {
		if err := m.resReader.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := m.objs.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	close(m.events)
	close(m.resolved)
	return firstErr
}

// Attach attaches the BPF program to the host-side veth of ifindex and installs
// the per-container policy in the BPF maps. Idempotent: re-Attach swaps the
// policy atomically; if that fails the previous policy stays in force.
func (m *Manager) Attach(ifindex int, p types.Policy) error {
	return m.attach(ifindex, p, false)
}

// Quarantine attaches like Attach but with a policy that drops all IPv4
// traffic. Used when a container's policy cannot be applied.
func (m *Manager) Quarantine(ifindex int) error {
	return m.attach(ifindex, types.Policy{}, true)
}

func (m *Manager) attach(ifindex int, p types.Policy, quarantine bool) error {
	if ifindex <= 0 {
		return fmt.Errorf("bad ifindex %d", ifindex)
	}
	ifx, err := ifindexToU32(ifindex)
	if err != nil {
		return err
	}
	if perr := m.policies.write(ifx, p, quarantine); perr != nil {
		return fmt.Errorf("write policy ifindex=%d: %w", ifindex, perr)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.links[ifindex]; ok {
		// Already attached; only the policy needed updating.
		return nil
	}

	// IMPORTANT: on a veth pair, the container's outbound traffic arrives at
	// the host-side peer as INGRESS (the host stack receives it). Attaching
	// the filter on egress here would catch packets going TO the container,
	// which is the opposite of what we want.
	egressLink, err := link.AttachTCX(link.TCXOptions{
		Interface: ifindex,
		Program:   m.objs.BlockyEgress,
		Attach:    ebpf.AttachTCXIngress,
	})
	if err != nil {
		return fmt.Errorf("attach egress tcx ifindex=%d: %w", ifindex, err)
	}

	// The response program runs on the inverse direction — packets going TO
	// the container. That's where DNS responses arrive. It never drops or
	// rewrites; only observes UDP/53 to populate the userspace IP→domain cache.
	responseLink, err := link.AttachTCX(link.TCXOptions{
		Interface: ifindex,
		Program:   m.objs.BlockyResponse,
		Attach:    ebpf.AttachTCXEgress,
	})
	if err != nil {
		_ = egressLink.Close()
		return fmt.Errorf("attach response tcx ifindex=%d: %w", ifindex, err)
	}

	if m.pinDir != "" {
		// Without the pins enforcement works but ends with the daemon.
		err := errors.Join(egressLink.Pin(m.linkPin(ifindex, "egress")),
			responseLink.Pin(m.linkPin(ifindex, "response")))
		if err != nil {
			m.log.Error().Err(err).Int("ifindex", ifindex).Msg("pinning links failed; they detach when blocky stops")
		}
	}
	m.links[ifindex] = attachedLinks{egress: egressLink, response: responseLink}
	return nil
}

// Detach removes both BPF programs from the veth and clears its map entries.
// The policy is cleared even if closing a link fails (the veth is often gone
// by the time a container dies).
func (m *Manager) Detach(ifindex int) error {
	m.mu.Lock()
	al, ok := m.links[ifindex]
	delete(m.links, ifindex)
	m.mu.Unlock()
	var errs []error
	if ok {
		// Unpin first: closing a pinned link does not detach it.
		_ = al.egress.Unpin()
		_ = al.response.Unpin()
		if err := al.egress.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close egress link ifindex=%d: %w", ifindex, err))
		}
		if err := al.response.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close response link ifindex=%d: %w", ifindex, err))
		}
	}
	ifx, err := ifindexToU32(ifindex)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	return errors.Join(append(errs, m.policies.clear(ifx))...)
}

func ifindexToU32(ifindex int) (uint32, error) {
	if ifindex < 0 || ifindex > math.MaxUint32 {
		return 0, fmt.Errorf("ifindex %d out of uint32 range", ifindex)
	}
	return uint32(ifindex), nil
}
