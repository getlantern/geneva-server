package bpfdp

// Counters are a generation's packet counters, both directions summed.
type Counters struct {
	PacketsIn   uint64
	BytesIn     uint64
	PacketsOut  uint64
	BytesOut    uint64
	Unchanged   uint64
	Dropped     uint64
	Tampered    uint64
	Expanded    uint64
	Errors      uint64
	CloneOK     uint64
	CloneFailed uint64
	EmitFailed  uint64
}

// Add accumulates o into c.
func (c *Counters) Add(o Counters) {
	c.PacketsIn += o.PacketsIn
	c.BytesIn += o.BytesIn
	c.PacketsOut += o.PacketsOut
	c.BytesOut += o.BytesOut
	c.Unchanged += o.Unchanged
	c.Dropped += o.Dropped
	c.Tampered += o.Tampered
	c.Expanded += o.Expanded
	c.Errors += o.Errors
	c.CloneOK += o.CloneOK
	c.CloneFailed += o.CloneFailed
	c.EmitFailed += o.EmitFailed
}
