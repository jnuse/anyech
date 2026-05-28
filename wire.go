package main

// tlsBuilder and tlsReader implement just enough of the TLS presentation
// language (length-prefixed vectors, big-endian integers) to encode and decode
// ECHConfigList structures without pulling in an external dependency.

type tlsBuilder struct {
	buf []byte
}

func (b *tlsBuilder) u8(v uint8)     { b.buf = append(b.buf, v) }
func (b *tlsBuilder) u16(v uint16)   { b.buf = append(b.buf, byte(v>>8), byte(v)) }
func (b *tlsBuilder) bytes(p []byte) { b.buf = append(b.buf, p...) }

// u16Prefixed writes whatever f appends, prefixed by its length as a uint16.
func (b *tlsBuilder) u16Prefixed(f func(*tlsBuilder)) {
	start := len(b.buf)
	b.buf = append(b.buf, 0, 0)
	f(b)
	n := len(b.buf) - start - 2
	b.buf[start] = byte(n >> 8)
	b.buf[start+1] = byte(n)
}

// u8Prefixed writes whatever f appends, prefixed by its length as a uint8.
func (b *tlsBuilder) u8Prefixed(f func(*tlsBuilder)) {
	start := len(b.buf)
	b.buf = append(b.buf, 0)
	f(b)
	b.buf[start] = byte(len(b.buf) - start - 1)
}

type tlsReader struct {
	buf []byte
}

func (r *tlsReader) empty() bool { return len(r.buf) == 0 }

func (r *tlsReader) readU8() (uint8, bool) {
	if len(r.buf) < 1 {
		return 0, false
	}
	v := r.buf[0]
	r.buf = r.buf[1:]
	return v, true
}

func (r *tlsReader) readU16() (uint16, bool) {
	if len(r.buf) < 2 {
		return 0, false
	}
	v := uint16(r.buf[0])<<8 | uint16(r.buf[1])
	r.buf = r.buf[2:]
	return v, true
}

func (r *tlsReader) readBytes(n int) ([]byte, bool) {
	if n < 0 || len(r.buf) < n {
		return nil, false
	}
	// Copy so the returned slice does not alias the source buffer.
	out := append([]byte(nil), r.buf[:n]...)
	r.buf = r.buf[n:]
	return out, true
}

func (r *tlsReader) readU8Prefixed() ([]byte, bool) {
	n, ok := r.readU8()
	if !ok {
		return nil, false
	}
	return r.readBytes(int(n))
}

func (r *tlsReader) readU16Prefixed() ([]byte, bool) {
	n, ok := r.readU16()
	if !ok {
		return nil, false
	}
	return r.readBytes(int(n))
}
