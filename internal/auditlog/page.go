package auditlog

// Page is a bounded, untrusted transport envelope. The collector validates every
// record against its own retained prefix and a separately queried witness head.
const PageSize = 128
const PageBytes = 2 << 20

type Page struct {
	Version int      `json:"version"`
	Profile string   `json:"profile"`
	Stream  string   `json:"stream"`
	After   int64    `json:"after"`
	Through int64    `json:"through"`
	Next    int64    `json:"next"`
	Records []Record `json:"records"`
}
