package transcode

import "encoding/binary"

// The tags of the transport frame for a plaintext value. A passthrough
// node holds one such frame, with no length before it, so the
// deserializer walks the frame to find where it ends.
const (
	tagNull      byte = 0x00
	tagUndefined byte = 0x01
	tagFalse     byte = 0x02
	tagTrue      byte = 0x03
	tagInt32     byte = 0x04
	tagInt64     byte = 0x05
	tagUint32    byte = 0x06
	tagUint64    byte = 0x07
	tagFloat32   byte = 0x08
	tagFloat64   byte = 0x09
	tagString    byte = 0x0A
	tagBytes     byte = 0x0B
	tagInt8      byte = 0x0C
	tagUint8     byte = 0x0D
	tagInt16     byte = 0x0E
	tagUint16    byte = 0x0F
	tagInt128    byte = 0x10
	tagUint128   byte = 0x11
	tagDate      byte = 0x12
	tagTimestamp byte = 0x13
	tagDecimal   byte = 0x14
	tagTypedNull byte = 0x15
	tagArray     byte = 0xF0
	tagObject    byte = 0xF1
	tagPlain     byte = 0xF2
	tagEnvelope  byte = 0xF3
)

// logicalUUID is the envelope id of a UUID, whose typed null is 16 bytes.
const logicalUUID = 5

// fixedWidth is the payload width of a fixed-width scalar, or -1.
func fixedWidth(tag byte) int {
	switch tag {
	case tagNull, tagUndefined, tagFalse, tagTrue:
		return 0
	case tagInt8, tagUint8:
		return 1
	case tagInt16, tagUint16:
		return 2
	case tagInt32, tagUint32, tagFloat32, tagDate:
		return 4
	case tagInt64, tagUint64, tagFloat64:
		return 8
	case tagTimestamp:
		return 12
	case tagInt128, tagUint128, tagDecimal:
		return 16
	}
	return -1
}

// frameEnd is the position after the one frame that starts at pos. It
// finds the frame's length and checks no value: the reader of the frame
// checks what it holds.
func frameEnd(buf []byte, pos, depth int) (int, error) {
	if depth > maxDepth || pos >= len(buf) {
		return 0, ErrMalformed
	}
	tag := buf[pos]
	pos++
	take := func(n int) (int, error) {
		if n < 0 || n > len(buf)-pos {
			return 0, ErrMalformed
		}
		return pos + n, nil
	}
	count := func() (int, error) {
		if len(buf)-pos < 4 {
			return 0, ErrMalformed
		}
		n := int(binary.LittleEndian.Uint32(buf[pos:]))
		pos += 4
		if n > len(buf)-pos {
			return 0, ErrMalformed
		}
		return n, nil
	}
	if w := fixedWidth(tag); w >= 0 {
		return take(w)
	}
	switch tag {
	case tagString, tagBytes:
		n, err := count()
		if err != nil {
			return 0, err
		}
		return take(n)
	case tagArray:
		n, err := count()
		if err != nil {
			return 0, err
		}
		for range n {
			if pos, err = frameEnd(buf, pos, depth+1); err != nil {
				return 0, err
			}
		}
		return pos, nil
	case tagObject:
		n, err := count()
		if err != nil {
			return 0, err
		}
		for range n {
			k, err := count()
			if err != nil {
				return 0, err
			}
			if pos, err = take(k); err != nil {
				return 0, err
			}
			if pos, err = frameEnd(buf, pos, depth+1); err != nil {
				return 0, err
			}
		}
		return pos, nil
	case tagPlain:
		return frameEnd(buf, pos, depth+1)
	case tagEnvelope:
		// The id, the parameter, then one physical value.
		var err error
		if pos, err = take(2); err != nil {
			return 0, err
		}
		return frameEnd(buf, pos, maxDepth)
	case tagTypedNull:
		// The type's header, then zeros to the width of a value of the
		// type, less the one byte the header's last tag takes.
		if pos >= len(buf) {
			return 0, ErrMalformed
		}
		inner := buf[pos]
		pos++
		width := fixedWidth(inner)
		if inner == tagEnvelope {
			if len(buf)-pos < 3 {
				return 0, ErrMalformed
			}
			id, physical := buf[pos], buf[pos+2]
			pos += 3
			width = fixedWidth(physical)
			if id == logicalUUID {
				width = 16
			}
		}
		if width < 1 {
			return 0, ErrMalformed
		}
		return take(width - 1)
	default:
		return 0, ErrMalformed
	}
}

// BytesOf reads a frame that holds one byte string: the form an index
// term crosses in.
func BytesOf(frame []byte) ([]byte, error) {
	if len(frame) < 5 || frame[0] != tagBytes {
		return nil, ErrUnsupportedShape
	}
	n := int(binary.LittleEndian.Uint32(frame[1:]))
	if n != len(frame)-5 {
		return nil, ErrMalformed
	}
	return frame[5:], nil
}
