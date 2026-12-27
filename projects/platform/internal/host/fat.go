package host

import (
	"bytes"
	bits "encoding/binary"
	"errors"
	"fmt"
	"io"
)

const sector = 512

// efiSystem is the type of the boot partition in a GPT.
var efiSystem = []byte{0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b}

type disk interface {
	io.ReaderAt
	io.WriterAt
}

// mediaFile is one file of the first-boot configuration.
type mediaFile struct {
	name string
	data []byte
}

func readAt(d io.ReaderAt, offset int64, size int) ([]byte, error) {
	content := make([]byte, size)
	_, err := d.ReadAt(content, offset)
	return content, err
}

// bootPartition returns the start of the FAT partition. The image for the Raspberry Pi has an MBR, the other one a GPT.
func bootPartition(d io.ReaderAt) (int64, error) {
	table, err := readAt(d, 0, sector)
	if err != nil {
		return 0, err
	}
	for entry := table[446:510]; len(entry) > 0; entry = entry[16:] {
		switch entry[4] {
		case 0x0c:
			return int64(bits.LittleEndian.Uint32(entry[8:])) * sector, nil
		case 0xee:
			return bootPartitionGPT(d)
		}
	}
	return 0, errors.New("the image has no boot partition")
}

func bootPartitionGPT(d io.ReaderAt) (int64, error) {
	header, err := readAt(d, sector, sector)
	if err != nil {
		return 0, err
	}
	count, size := int(bits.LittleEndian.Uint32(header[80:])), int(bits.LittleEndian.Uint32(header[84:]))
	if string(header[:8]) != "EFI PART" || count > 1024 || size < 128 || size > 4096 {
		return 0, errors.New("invalid partition table")
	}
	entries, err := readAt(d, int64(bits.LittleEndian.Uint64(header[72:]))*sector, count*size)
	if err != nil {
		return 0, err
	}
	for ; len(entries) > 0; entries = entries[size:] {
		if bytes.Equal(entries[:16], efiSystem) {
			return int64(bits.LittleEndian.Uint64(entries[32:])) * sector, nil
		}
	}
	return 0, errors.New("the image has no boot partition")
}

// addDirectory adds a directory to the FAT16 file system at start and renames the file system.
func addDirectory(d disk, start int64, label, name string, files []mediaFile) error {
	boot, err := readAt(d, start, sector)
	if err != nil {
		return err
	}
	word := bits.LittleEndian.Uint16
	if string(boot[54:62]) != "FAT16   " || word(boot[11:]) != sector || boot[13] == 0 {
		return errors.New("the boot partition is not FAT16")
	}
	cluster, copies := int(boot[13])*sector, int64(boot[16])
	tableStart, tableSize := start+int64(word(boot[14:]))*sector, int(word(boot[22:]))*sector
	rootStart := tableStart + copies*int64(tableSize)
	table, err := readAt(d, tableStart, tableSize)
	if err != nil {
		return err
	}
	root, err := readAt(d, rootStart, int(word(boot[17:]))*32)
	if err != nil {
		return err
	}
	dataStart := rootStart + int64(len(root))
	total := int64(word(boot[19:]))
	if total == 0 {
		total = int64(bits.LittleEndian.Uint32(boot[32:]))
	}
	end := min(int((start+total*sector-dataStart)/int64(cluster))+2, tableSize/2)

	// The first two numbers are reserved.
	next := 2
	free := func() int {
		for next < end && word(table[2*next:]) != 0 {
			next++
		}
		return next
	}
	store := func(content []byte) (int, error) {
		first, previous := 0, 0
		for len(content) > 0 {
			current := free()
			if current == end {
				return 0, errors.New("the boot partition is full")
			}
			block := make([]byte, cluster)
			content = content[copy(block, content):]
			if _, err := d.WriteAt(block, dataStart+int64(current-2)*int64(cluster)); err != nil {
				return 0, err
			}
			bits.LittleEndian.PutUint16(table[2*current:], 0xffff)
			if previous == 0 {
				first = current
			} else {
				bits.LittleEndian.PutUint16(table[2*previous:], uint16(current))
			}
			previous = current
		}
		return first, nil
	}

	var listing []byte
	for i, f := range files {
		first, err := store(f.data)
		if err != nil {
			return err
		}
		listing = append(listing, directoryEntry(f.name, fmt.Sprintf("FILE%04d", i), 0x20, first, len(f.data))...)
	}
	own := free()
	listing = append(append(shortEntry(".", 0x10, own, 0), shortEntry("..", 0x10, 0, 0)...), listing...)
	if _, err := store(listing); err != nil {
		return err
	}

	named, position := false, 0
	for ; position < len(root) && root[position] != 0; position += 32 {
		if attributes := root[position+11]; attributes&0x08 != 0 && attributes != 0x0f {
			copy(root[position:], fmt.Sprintf("%-11s", label))
			named = true
		}
	}
	entry := directoryEntry(name, "MEDIA", 0x10, own, 0)
	if !named || position+len(entry) > len(root) {
		return errors.New("unexpected root directory of the boot partition")
	}
	copy(root[position:], entry)
	copy(boot[43:54], fmt.Sprintf("%-11s", label))

	for i := range copies {
		if _, err := d.WriteAt(table, tableStart+i*int64(tableSize)); err != nil {
			return err
		}
	}
	if _, err := d.WriteAt(root, rootStart); err != nil {
		return err
	}
	_, err = d.WriteAt(boot, start)
	return err
}

func shortEntry(short string, attributes byte, first, size int) []byte {
	const firstOfJanuary1980 = 0x21
	entry := make([]byte, 32)
	copy(entry, fmt.Sprintf("%-11s", short))
	entry[11] = attributes
	bits.LittleEndian.PutUint16(entry[24:], firstOfJanuary1980)
	bits.LittleEndian.PutUint16(entry[26:], uint16(first))
	bits.LittleEndian.PutUint32(entry[28:], uint32(size))
	return entry
}

// directoryEntry stores an ASCII name in entries of 13 characters, the last part first, in front of the short name.
func directoryEntry(name, short string, attributes byte, first, size int) []byte {
	last := shortEntry(short, attributes, first, size)
	checksum := byte(0)
	for _, c := range last[:11] {
		checksum = checksum<<7 | checksum>>1
		checksum += c
	}
	var result []byte
	parts := (len(name) + 12) / 13
	for part := parts; part > 0; part-- {
		entry := make([]byte, 32)
		entry[0], entry[11], entry[13] = byte(part), 0x0f, checksum
		if part == parts {
			entry[0] |= 0x40
		}
		for i, offset := range []int{1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30} {
			character := uint16(0xffff)
			switch position := (part-1)*13 + i; {
			case position < len(name):
				character = uint16(name[position])
			case position == len(name):
				character = 0
			}
			bits.LittleEndian.PutUint16(entry[offset:], character)
		}
		result = append(result, entry...)
	}
	return append(result, last...)
}
