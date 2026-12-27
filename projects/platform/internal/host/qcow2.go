package host

import (
	"bytes"
	bits "encoding/binary"
	"errors"
	"io"
)

// writeQCOW2 stores a raw disk in the format that Oracle imports. Empty clusters take no space.
// The file holds the header, the reference table, the first-level table, all second-level tables,
// the data and the reference counts, in this order.
func writeQCOW2(to io.WriterAt, from io.ReaderAt, size int64) error {
	const (
		clusterBits = 16
		cluster     = 1 << clusterBits
		perTable    = cluster / 8
		perBlock    = cluster / 2
		used        = 1 << 63
	)
	clusters := (size + cluster - 1) / cluster
	tables := (clusters + perTable - 1) / perTable
	if tables > perTable {
		return errors.New("the disk is too large")
	}
	const firstTable = 3
	second := make([]byte, tables*cluster)
	next := firstTable + tables
	block, empty := make([]byte, cluster), make([]byte, cluster)
	for number := range clusters {
		clear(block)
		if n, err := from.ReadAt(block, number*cluster); err != nil && !(errors.Is(err, io.EOF) && n > 0) {
			return err
		}
		if bytes.Equal(block, empty) {
			continue
		}
		if _, err := to.WriteAt(block, next*cluster); err != nil {
			return err
		}
		bits.BigEndian.PutUint64(second[number*8:], uint64(next*cluster)|used)
		next++
	}

	first := make([]byte, cluster)
	for table := range tables {
		bits.BigEndian.PutUint64(first[table*8:], uint64((firstTable+table)*cluster)|used)
	}
	// The blocks of the reference counts count themselves.
	blocks := int64(1)
	for blocks*perBlock < next+blocks {
		blocks++
	}
	references, counts := make([]byte, cluster), make([]byte, blocks*cluster)
	for number := range blocks {
		bits.BigEndian.PutUint64(references[number*8:], uint64((next+number)*cluster))
	}
	for number := range next + blocks {
		bits.BigEndian.PutUint16(counts[number*2:], 1)
	}

	header := make([]byte, cluster)
	copy(header, "QFI\xfb")
	bits.BigEndian.PutUint32(header[4:], 2)
	bits.BigEndian.PutUint32(header[20:], clusterBits)
	bits.BigEndian.PutUint64(header[24:], uint64(size))
	bits.BigEndian.PutUint32(header[36:], uint32(tables))
	bits.BigEndian.PutUint64(header[40:], 2*cluster)
	bits.BigEndian.PutUint64(header[48:], cluster)
	bits.BigEndian.PutUint32(header[56:], 1)
	for _, part := range []struct {
		data   []byte
		number int64
	}{{references, 1}, {first, 2}, {second, firstTable}, {counts, next}, {header, 0}} {
		if _, err := to.WriteAt(part.data, part.number*cluster); err != nil {
			return err
		}
	}
	return nil
}
