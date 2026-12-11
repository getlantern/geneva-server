package main

import (
	"strings"
	"testing"
)

func validRun(mode string) *runCmd {
	return &runCmd{
		Mode: mode, Iface: "eth0", Port: 443, BPFFSDir: "/sys/fs/bpf/geneva-server",
		FlowTableSize: 262144, AdapterStateFile: "/var/lib/geneva-server/adapter-state.json",
	}
}

func TestValidateGenerationBudget(t *testing.T) {
	for _, n := range []int{-1, 33} {
		o := validRun("eval")
		o.MaxGenerations = n
		if err := o.validate(); err == nil {
			t.Errorf("accepted max generations %d", n)
		}
	}
	o := validRun("eval")
	if err := o.validate(); err != nil || o.MaxGenerations != 3 {
		t.Fatalf("default budget = %d, %v", o.MaxGenerations, err)
	}
	o = validRun("eval")
	o.MaxGenerations = 1
	if err := o.validate(); err != nil || o.MaxGenerations != 1 {
		t.Fatalf("single-generation budget = %d, %v", o.MaxGenerations, err)
	}
}

func TestValidateRequiresDatapathSettings(t *testing.T) {
	for name, mutate := range map[string]func(*runCmd){
		"--iface":           func(o *runCmd) { o.Iface = " " },
		"--bpffs-dir":       func(o *runCmd) { o.BPFFSDir = "" },
		"--flow-table-size": func(o *runCmd) { o.FlowTableSize = 0 },
		"--mode":            func(o *runCmd) { o.Mode = "lab" },
	} {
		for _, mode := range []string{"prod", "eval"} {
			o := validRun(mode)
			mutate(o)
			if err := o.validate(); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s in %s: error %v", name, mode, err)
			}
		}
	}
	if err := validRun("prod").validate(); err != nil {
		t.Fatal(err)
	}
}

func TestAuthoritativeProductionRequiresDurableAdapterState(t *testing.T) {
	o := validRun("prod")
	o.AdapterStateFile = "   "
	if err := o.validate(); err == nil || !strings.Contains(err.Error(), "requires --adapter-state-file") {
		t.Fatalf("empty adapter state path error = %v", err)
	}
}
