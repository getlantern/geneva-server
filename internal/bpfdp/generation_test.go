package bpfdp

import (
	"errors"
	"fmt"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestRejectedByVerifier(t *testing.T) {
	log := []string{"R1 invalid mem access 'scalar'", "processed 12 insns"}
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"refused", &ebpf.VerifierError{Cause: unix.EACCES, Log: log}, true},
		{"invalid", &ebpf.VerifierError{Cause: unix.EINVAL, Log: log}, true},
		{"too complex", &ebpf.VerifierError{Cause: unix.E2BIG, Log: log}, true},
		{"wrapped", fmt.Errorf("load: %w", &ebpf.VerifierError{Cause: unix.EACCES, Log: log}), true},
		{"out of memory", &ebpf.VerifierError{Cause: unix.ENOMEM}, false},
		{"out of memory with log", &ebpf.VerifierError{Cause: unix.ENOMEM, Log: log}, false},
		{"no log", &ebpf.VerifierError{Cause: unix.EINVAL}, false},
		{"permission", &ebpf.VerifierError{Cause: unix.EPERM, Log: log}, false},
		{"not a verifier error", unix.EACCES, false},
		{"other", errors.New("map create failed"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := rejectedByVerifier(tc.err); got != tc.want {
				t.Fatalf("rejectedByVerifier(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
