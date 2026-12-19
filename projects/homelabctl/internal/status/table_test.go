package status

import "testing"

func TestVisibleColsKeepsDomainDetails(t *testing.T) {
	cols := visibleCols([]tableCol{
		col("status", "running"),
		col("ipv4", "203.0.113.10"),
		col("type", "cx33"),
		col("location", "fsn1"),
	})
	if len(cols) != 4 || cols[0].header != "status" || cols[1].header != "ipv4" {
		t.Fatalf("%+v", cols)
	}
}

func TestVisibleColsSkipsEmpty(t *testing.T) {
	cols := visibleCols([]tableCol{col("status", "running"), col("ipv6", "")})
	if len(cols) != 1 || cols[0].header != "status" {
		t.Fatalf("%+v", cols)
	}
}
