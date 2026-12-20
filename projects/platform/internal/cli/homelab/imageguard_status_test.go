package homelab

import "testing"

func TestAgentReport(t *testing.T) {
	data := []byte(`partial
{"msg":"imageguard observation","node":"a","generation":1,"connected":true}
{"msg":"imageguard observation","node":"a","generation":2,"connected":false,"failure":"test"}
{"msg":"imageguard observation","node":"b","generation":3}
`)
	r, ok := latestAgent(data, "a")
	if !ok || r.Generation != 2 || r.Connected || r.Failure != "test" {
		t.Fatal(r)
	}
	if _, ok = latestAgent(data, "missing"); ok {
		t.Fatal("unobserved node")
	}
}
