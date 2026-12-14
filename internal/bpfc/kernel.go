package bpfc

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf/btf"
)

// Kernel holds the facts about the running kernel the generated code depends
// on, read from vmlinux BTF so the compiler needs no CO-RE relocations.
type Kernel struct {
	// CastToKernCtx is the BTF id of the bpf_cast_to_kern_ctx kfunc.
	CastToKernCtx btf.TypeID
	// IPSummed locates the 2-bit ip_summed bitfield of struct sk_buff.
	IPSummedByte  int16
	IPSummedShift uint8
	// CsumStart, CsumOffset and NetworkHeader are u16 offsets of the
	// sk_buff fields of the same names.
	CsumStart     int16
	CsumOffset    int16
	NetworkHeader int16
}

// Checksum states of sk_buff.ip_summed.
const (
	checksumNone        = 0
	checksumUnnecessary = 1
	checksumComplete    = 2
	checksumPartial     = 3
)

// LoadKernel reads the kernel facts from vmlinux BTF.
func LoadKernel() (Kernel, error) {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return Kernel{}, fmt.Errorf("load kernel BTF: %w", err)
	}
	return kernelFromSpec(spec)
}

func kernelFromSpec(spec *btf.Spec) (Kernel, error) {
	var k Kernel
	var fn *btf.Func
	if err := spec.TypeByName("bpf_cast_to_kern_ctx", &fn); err != nil {
		return k, fmt.Errorf("kfunc bpf_cast_to_kern_ctx (kernel 6.2+): %w", err)
	}
	id, err := spec.TypeID(fn)
	if err != nil {
		return k, err
	}
	k.CastToKernCtx = id

	var skb *btf.Struct
	if err := spec.TypeByName("sk_buff", &skb); err != nil {
		return k, fmt.Errorf("struct sk_buff: %w", err)
	}
	members := map[string]btf.Member{}
	var walk func(ms []btf.Member, base btf.Bits)
	walk = func(ms []btf.Member, base btf.Bits) {
		for _, m := range ms {
			m.Offset += base
			if m.Name != "" {
				if _, seen := members[m.Name]; !seen {
					members[m.Name] = m
				}
			}
			switch t := btf.UnderlyingType(m.Type).(type) {
			case *btf.Struct:
				walk(t.Members, m.Offset)
			case *btf.Union:
				walk(t.Members, m.Offset)
			}
		}
	}
	walk(skb.Members, 0)

	ips, ok := members["ip_summed"]
	if !ok || ips.BitfieldSize != 2 {
		return k, errors.New("sk_buff.ip_summed is not a 2-bit bitfield")
	}
	k.IPSummedByte = int16(ips.Offset / 8)
	k.IPSummedShift = uint8(ips.Offset % 8)
	if int(k.IPSummedShift)+2 > 8 {
		return k, errors.New("sk_buff.ip_summed straddles a byte")
	}
	for name, dst := range map[string]*int16{
		"csum_start":     &k.CsumStart,
		"csum_offset":    &k.CsumOffset,
		"network_header": &k.NetworkHeader,
	} {
		m, ok := members[name]
		if !ok {
			return k, fmt.Errorf("sk_buff.%s not found", name)
		}
		if m.Offset%8 != 0 || m.BitfieldSize != 0 {
			return k, fmt.Errorf("sk_buff.%s is not byte aligned", name)
		}
		size, err := btf.Sizeof(m.Type)
		if err != nil || size != 2 {
			return k, fmt.Errorf("sk_buff.%s is not a u16", name)
		}
		*dst = int16(m.Offset / 8)
	}
	return k, nil
}
