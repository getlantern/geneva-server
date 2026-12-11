package bpfc

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/getlantern/geneva"
	"github.com/getlantern/geneva/strategy"
)

func requireBPF(t testing.TB) Kernel {
	t.Helper()
	if os.Getenv("GENEVA_BPF_INTEGRATION") != "1" {
		t.Skip("set GENEVA_BPF_INTEGRATION=1 and run as root")
	}
	k, err := LoadKernel()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// loadDirection loads a compiled direction with fresh maps.
func loadDirection(t testing.TB, d *Direction, tg Target) *ebpf.Collection {
	t.Helper()
	attach := ebpf.AttachTCXEgress
	if tg.Ingress {
		attach = ebpf.AttachTCXIngress
	}
	ps, err := d.ProgramSpec("geneva_gen", attach)
	if err != nil {
		t.Fatal(err)
	}
	scratch, err := ScratchSpec(tg.Layout)
	if err != nil {
		t.Fatal(err)
	}
	spec := &ebpf.CollectionSpec{
		Maps: map[string]*ebpf.MapSpec{
			string(ScratchMap): scratch,
			string(GasMap):     GasSpec(),
			string(StatsMap):   StatsSpec(),
		},
		Programs: map[string]*ebpf.ProgramSpec{"geneva_gen": ps},
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{LogSizeStart: 1 << 20},
	})
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			lines := ve.Log
			if len(lines) > 60 {
				lines = lines[len(lines)-60:]
			}
			t.Fatalf("verifier: %v\n%s", err, strings.Join(lines, "\n"))
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { coll.Close() })
	return coll
}

func TestVerifierLibraryStrategies(t *testing.T) {
	k := requireBPF(t)
	for i, s := range geneva.Strategies {
		st, err := strategy.ParseStrategy(s)
		if err != nil {
			t.Fatal(err)
		}
		for _, ingress := range []bool{false, true} {
			f := st.Outbound
			if ingress {
				f = st.Inbound
			}
			tg := testTarget(ingress)
			tg.Kernel = k
			d, err := Compile(f, tg)
			if err != nil {
				t.Fatalf("compile %q: %v", s, err)
			}
			t.Run(strings.Join([]string{"s", itoa(i), dirName(ingress)}, "_"), func(t *testing.T) {
				loadDirection(t, d, tg)
			})
		}
	}
}

func dirName(ingress bool) string {
	if ingress {
		return "in"
	}
	return "out"
}

func itoa(i int) string {
	if i < 10 {
		return string(rune('0' + i))
	}
	return itoa(i/10) + string(rune('0'+i%10))
}
