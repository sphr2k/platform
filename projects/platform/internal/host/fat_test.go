package host

import (
	"bytes"
	bits "encoding/binary"
	"os"
	"strings"
	"testing"
)

func TestAddDirectory(t *testing.T) {
	const start, cluster = 4 * sector, 2 * sector
	d, err := os.Create(t.TempDir() + "/disk")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	put := bits.LittleEndian.PutUint16
	content := make([]byte, start+64*sector)
	content[446+4], content[446+8] = 0x0c, start/sector
	boot := content[start:]
	put(boot[11:], sector)
	boot[13], boot[14], boot[16] = 2, 1, 2 // cluster, reserved sectors, tables
	put(boot[17:], 32)
	put(boot[19:], 64)
	put(boot[22:], 1)
	copy(boot[43:], "EFI        FAT16   ")
	copy(boot[3*sector:], shortEntry("EFI", 0x08, 0, 0))
	put(boot[sector+4:], 0xffff) // cluster 2 is in use
	if _, err := d.Write(content); err != nil {
		t.Fatal(err)
	}

	if found, err := bootPartition(d); err != nil || found != start {
		t.Fatal(found, err)
	}
	long := bytes.Repeat([]byte("0123456789abcdef"), cluster/16+1)
	if err := addDirectory(d, start, "COMBUSTION", "combustion", []mediaFile{{"script", []byte("first")}, {"a-rather-long-name.conf", long}}); err != nil {
		t.Fatal(err)
	}
	if boot, err = readAt(d, start, 64*sector); err != nil {
		t.Fatal(err)
	}
	table, root, data := boot[sector:2*sector], boot[3*sector:], boot[5*sector:]
	at := func(number int) []byte { return data[(number-2)*cluster:][:cluster] }
	if !bytes.Equal(table, boot[2*sector:3*sector]) || string(boot[43:54]) != "COMBUSTION " || string(root[:11]) != "COMBUSTION " {
		t.Fatal("tables or labels differ")
	}
	// Clusters: 3 script, 4 and 5 the long file, 6 the directory.
	directory := at(6)
	if string(root[64:75]) != "MEDIA      " || root[64+26] != 6 || directory[0] != '.' || directory[26] != 6 || directory[64] != 0x41 {
		t.Fatalf("%x\n%x", root[32:96], directory[:128])
	}
	if !strings.HasPrefix(string(at(3)), "first\x00") || !bytes.Equal(append(bytes.Clone(at(4)), at(5)[:16]...), long) || table[8] != 5 {
		t.Fatal("wrong content")
	}
}

func TestSignedChecksum(t *testing.T) {
	if _, err := signedChecksum([]byte("0  image\n"), []byte("-----BEGIN PGP SIGNATURE-----\n\n-----END PGP SIGNATURE-----\n"), "image"); err == nil {
		t.Fatal("accepted a checksum without a signature")
	}
}
