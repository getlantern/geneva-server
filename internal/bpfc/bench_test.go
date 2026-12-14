package bpfc

import (
	"testing"

	"github.com/getlantern/geneva/strategy"
)

// BenchmarkGeneration reports the kernel's own per-packet run time of an
// outbound generation program, measured by BPF_PROG_TEST_RUN. It excludes
// the dispatcher and the cost of a clone reaching the wire.
func BenchmarkGeneration(b *testing.B) {
	k := requireBPF(b)
	data := testPackets(b)["data"]
	frame := make([]byte, 14, 14+len(data))
	frame[12], frame[13] = 0x08, 0x00
	frame = append(frame, data...)
	for _, c := range []struct{ name, dna string }{
		{"no-match", `[TCP:flags:S]-duplicate-| \/`},
		{"tamper", `[TCP:flags:PA]-tamper{TCP:window:replace:100}-| \/`},
		{"tamper-options", `[TCP:flags:PA]-tamper{TCP:options-mss:replace:1400}-| \/`},
		{"drop", `[TCP:flags:PA]-drop-| \/`},
		{"fragment", `[TCP:flags:PA]-fragment{tcp:8:True}-| \/`},
	} {
		b.Run(c.name, func(b *testing.B) {
			st, err := strategy.ParseStrategy(c.dna)
			if err != nil {
				b.Fatal(err)
			}
			tg := testTarget(false)
			tg.Kernel = k
			d, err := Compile(st.Outbound, tg)
			if err != nil {
				b.Fatal(err)
			}
			prog := loadDirection(b, d, tg).Programs["geneva_gen"]
			// Outputs before the last are clones, which test_run cannot
			// deliver; the run still pays for building them.
			b.ResetTimer()
			_, per, err := prog.Benchmark(frame, b.N, b.ResetTimer)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportMetric(float64(per.Nanoseconds()), "kernel-ns/op")
		})
	}
}
