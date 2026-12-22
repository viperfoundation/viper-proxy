package cdn

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
)

// Minimal RFC 6455 WebSocket framing: one binary message carries one layer packet. No extensions
// (no permessage-deflate: the packets are random-looking and do not compress).

const (
	opCont   = 0
	opBinary = 2
	opClose  = 8
	opPing   = 9
	opPong   = 10
	maxMsg   = 1 << 16 // layer packets are at most a few KB; anything larger is refused
	wsGUID   = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

func acceptKey(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// wsConn is a net.Conn where each Write is one binary message and each Read returns one whole message.
type wsConn struct {
	net.Conn
	r      *bufio.Reader
	client bool // clients mask their frames (RFC 6455 §5.3)
	wm     sync.Mutex
}

func (c *wsConn) writeFrame(op byte, p []byte) error {
	h := make([]byte, 0, 14+len(p))
	h = append(h, 0x80|op)
	m := byte(0)
	if c.client {
		m = 0x80
	}
	switch n := len(p); {
	case n < 126:
		h = append(h, m|byte(n))
	case n < 1<<16:
		h = binary.BigEndian.AppendUint16(append(h, m|126), uint16(n))
	default:
		h = binary.BigEndian.AppendUint64(append(h, m|127), uint64(n))
	}
	if c.client {
		var mask [4]byte
		rand.Read(mask[:])
		h = append(h, mask[:]...)
		for i, b := range p {
			h = append(h, b^mask[i&3])
		}
	} else {
		h = append(h, p...)
	}
	c.wm.Lock()
	defer c.wm.Unlock()
	_, err := c.Conn.Write(h)
	return err
}

func (c *wsConn) Write(p []byte) (int, error) {
	if len(p) > maxMsg {
		return 0, errors.New("cdn: packet too large")
	}
	if err := c.writeFrame(opBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Read returns the next whole data message; it answers pings and treats close as EOF.
func (c *wsConn) Read(p []byte) (int, error) {
	var msg []byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(c.r, h[:]); err != nil {
			return 0, err
		}
		fin, op, masked := h[0]&0x80 != 0, h[0]&0x0f, h[1]&0x80 != 0
		if masked == c.client { // RFC 6455: servers must not mask, clients must
			return 0, errors.New("cdn: bad frame mask")
		}
		n := uint64(h[1] & 0x7f)
		switch n {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(c.r, b[:]); err != nil {
				return 0, err
			}
			n = uint64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(c.r, b[:]); err != nil {
				return 0, err
			}
			n = binary.BigEndian.Uint64(b[:])
		}
		if n+uint64(len(msg)) > maxMsg {
			return 0, errors.New("cdn: message too large")
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(c.r, mask[:]); err != nil {
				return 0, err
			}
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(c.r, b); err != nil {
			return 0, err
		}
		if masked {
			for i := range b {
				b[i] ^= mask[i&3]
			}
		}
		switch op {
		case opPing:
			c.writeFrame(opPong, b)
			continue
		case opPong:
			continue
		case opClose:
			c.writeFrame(opClose, nil)
			return 0, io.EOF
		case opBinary, 1, opCont:
			msg = append(msg, b...)
		default:
			return 0, errors.New("cdn: unknown opcode")
		}
		if fin {
			if len(msg) > len(p) {
				return 0, errors.New("cdn: packet larger than buffer")
			}
			return copy(p, msg), nil
		}
	}
}
