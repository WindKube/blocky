package bpf

import (
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// kernelFeature is something blocky.c or the manager needs, with the first
// Linux release that has it.
type kernelFeature struct {
	name, since string
	probe       func() error
}

var kernelFeatures = []kernelFeature{
	{"BPF ring buffer", "5.8", func() error { return features.HaveMapType(ebpf.RingBuf) }},
	{"LPM trie map", "4.11", func() error { return features.HaveMapType(ebpf.LPMTrie) }},
	{"LRU hash map", "4.10", func() error { return features.HaveMapType(ebpf.LRUHash) }},
	{"bpf_loop helper", "5.17", func() error { return features.HaveProgramHelper(ebpf.SchedCLS, asm.FnLoop) }},
	{"TCX attachment", "6.6", haveTCX},
}

// haveTCX attaches to an ifindex that doesn't exist: ENODEV when the kernel
// has TCX, ErrNotSupported (from link's own probe) when it doesn't.
func haveTCX() error {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:         ebpf.SchedCLS,
		License:      "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
	})
	if err != nil {
		return err
	}
	defer func() { _ = prog.Close() }()
	l, err := link.AttachTCX(link.TCXOptions{Interface: math.MaxInt32, Program: prog, Attach: ebpf.AttachTCXIngress})
	if err == nil {
		return l.Close()
	}
	if errors.Is(err, ebpf.ErrNotSupported) {
		return err
	}
	return nil
}

// checkKernel names every feature the running kernel lacks.
func checkKernel() error {
	var missing []string
	for _, f := range kernelFeatures {
		err := f.probe()
		if errors.Is(err, ebpf.ErrNotSupported) {
			missing = append(missing, fmt.Sprintf("%s (Linux %s)", f.name, f.since))
		} else if err != nil {
			return fmt.Errorf("probe %s: %w", f.name, err)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("kernel %s is not supported (blocky needs Linux 6.6 or later), missing: %s",
		kernelRelease(), strings.Join(missing, ", "))
}

func kernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "unknown"
	}
	return unix.ByteSliceToString(u.Release[:])
}
