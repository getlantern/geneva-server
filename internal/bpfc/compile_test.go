package bpfc

import (
	"errors"
	"strings"
	"testing"

	"github.com/getlantern/geneva"
	"github.com/getlantern/geneva/strategy"
)

var testKernel = Kernel{
	CastToKernCtx: 1,
	IPSummedByte:  128,
	IPSummedShift: 5,
	CsumStart:     160,
	CsumOffset:    162,
	NetworkHeader: 180,
}

func testTarget(ingress bool) Target {
	l, err := NewLayout(1500, 16)
	if err != nil {
		panic(err)
	}
	return Target{Layout: l, Kernel: testKernel, L2: 14, Ingress: ingress}
}

func TestCompileLibraryStrategies(t *testing.T) {
	for _, s := range geneva.Strategies {
		st, err := strategy.ParseStrategy(s)
		if err != nil {
			t.Fatalf("parse %q: %v", s, err)
		}
		for _, ingress := range []bool{false, true} {
			f := st.Outbound
			if ingress {
				f = st.Inbound
			}
			d, err := Compile(f, testTarget(ingress))
			if err != nil {
				t.Errorf("compile %q (ingress %v): %v", s, ingress, err)
				continue
			}
			if _, err := d.Program.Compile(); err != nil {
				t.Errorf("codegen %q (ingress %v): %v", s, ingress, err)
			}
		}
	}
}

func TestCompileRejectsInboundSleep(t *testing.T) {
	st, err := strategy.ParseStrategy(`\/ [TCP:flags:SA]-sleep{0.1}-|`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Compile(st.Inbound, testTarget(true))
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("got %v, want ErrUnsupported", err)
	}
	if _, err := Compile(st.Inbound, testTarget(false)); err != nil {
		t.Fatalf("outbound sleep: %v", err)
	}
}

func TestCompileRejectsDelayBeyondHorizon(t *testing.T) {
	for dna, ok := range map[string]bool{
		`[TCP:flags:SA]-sleep{10}-| \/`:                         true,
		`[TCP:flags:SA]-sleep{10.5}-| \/`:                       false,
		`[TCP:flags:SA]-sleep{6}(sleep{6},)-| \/`:               false,
		`[TCP:flags:SA]-duplicate(sleep{6},sleep{6})-| \/`:      true,
		`[TCP:flags:SA]-sleep{6}-| [TCP:flags:S]-sleep{6}-| \/`: true,
	} {
		st, err := strategy.ParseStrategy(dna)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Compile(st.Outbound, testTarget(false))
		if ok && err != nil {
			t.Errorf("%s: %v", dna, err)
		}
		if !ok && !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: got %v, want ErrUnsupported", dna, err)
		}
	}
}

func TestCompileRejectsOversizedLoadTamper(t *testing.T) {
	big := strings.Repeat("a", 5000)
	st, err := strategy.ParseStrategy(`[TCP:flags:PA]-tamper{TCP:load:replace:` + big + `}-| \/`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Compile(st.Outbound, testTarget(false)); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("got %v, want ErrUnsupported", err)
	}
}

func TestCompileRejectsTooManyBuffers(t *testing.T) {
	st, err := strategy.ParseStrategy(`[TCP:flags:PA]-fragment{tcp:-1:True}(fragment{tcp:-1:True}(fragment{tcp:-1:True}(fragment{tcp:-1:True}(fragment{tcp:-1:True}(fragment{tcp:-1:True}(fragment{tcp:-1:True}(fragment{tcp:-1:True}(fragment{tcp:-1:True},),),),),),),),)-| \/`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Compile(st.Outbound, testTarget(false))
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("got %v, want ErrUnsupported", err)
	}
}

func TestCompileRejectsTooManyOutputs(t *testing.T) {
	// Each tree sends the original twice; the original needs no buffer, so
	// only the output limit stops 33 of them.
	var b strings.Builder
	for range 33 {
		b.WriteString(`[TCP:flags:A]-duplicate-| `)
	}
	b.WriteString(`\/`)
	st, err := strategy.ParseStrategy(b.String())
	if err != nil {
		t.Fatal(err)
	}
	_, err = Compile(st.Outbound, testTarget(false))
	if !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), "packets for one input") {
		t.Fatalf("got %v, want the output limit", err)
	}
}

func TestCompileRejectsOverflowingSleeps(t *testing.T) {
	// Two sleeps whose sum overflows a signed duration.
	st, err := strategy.ParseStrategy(`[TCP:flags:SA]-sleep{5000000000}(sleep{5000000000},)-| \/`)
	if err != nil {
		t.Skipf("library rejects the durations: %v", err)
	}
	if _, err := Compile(st.Outbound, testTarget(false)); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("got %v, want ErrUnsupported", err)
	}
}
