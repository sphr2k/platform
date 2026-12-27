package host

import (
	"bytes"
	bits "encoding/binary"
	"os"
	"testing"
)

func TestWriteQCOW2(t *testing.T) {
	const cluster = 1 << 16
	disk := make([]byte, 3*cluster+512)
	copy(disk[2*cluster:], "second")
	copy(disk[3*cluster:], "last")
	file, err := os.Create(t.TempDir() + "/disk.qcow2")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := writeQCOW2(file, bytes.NewReader(disk), int64(len(disk))); err != nil {
		t.Fatal(err)
	}
	// Header, two tables, one second-level table, two clusters of data, one block of counts.
	image, err := readAt(file, 0, 7*cluster)
	if err != nil {
		t.Fatal(err)
	}
	at := func(table, entry int) int {
		return int(bits.BigEndian.Uint64(image[table+8*entry:]) &^ (1 << 63))
	}
	second := at(2*cluster, 0)
	if at(second, 0) != 0 || at(second, 1) != 0 || !bytes.HasPrefix(image[at(second, 2):], []byte("second")) || !bytes.HasPrefix(image[at(second, 3):], []byte("last")) {
		t.Fatal("wrong mapping")
	}
	if bits.BigEndian.Uint64(image[24:]) != uint64(len(disk)) || at(cluster, 0) != 6*cluster {
		t.Fatal("wrong header or reference table")
	}
}
