package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	roleControl    byte = 1
	roleData       byte = 2
	rolePool       byte = 3 // an idle pooled connection: the next TCP flow's route header comes on it
	cmdPing        byte = 1
	cmdPong        byte = 2
	cmdOpen        byte = 3
	resultReady    byte = 1
	resultRejected byte = 2
	tcpChunk            = 32 * 1024
	maxDatagram         = 65507
)

type ticket [16]byte

const versionMagic = "BHI1"

var errAuthentication = errors.New("peer authentication failed")

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(data) {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func proof(c config, side string, hello, serverNonce, clientNonce []byte) []byte {
	mac := hmac.New(sha256.New, []byte(c.token))
	mac.Write([]byte("backhaul-independent/v1/" + c.Transport + "/" + side + "\x00"))
	mac.Write(hello)
	mac.Write(serverNonce)
	mac.Write(clientNonce)
	return mac.Sum(nil)
}

func authenticateClient(conn channel, c config, role byte, id ticket) error {
	if err := conn.SetDeadline(time.Now().Add(setupTimeout)); err != nil {
		return err
	}
	hello := append([]byte(versionMagic), role)
	hello = append(hello, id[:]...)
	if err := writeAll(conn, hello); err != nil {
		return err
	}
	var serverNonce, clientNonce, reply [sha256.Size]byte
	if _, err := io.ReadFull(conn, serverNonce[:]); err != nil {
		return err
	}
	if _, err := rand.Read(clientNonce[:]); err != nil {
		return err
	}
	signature := proof(c, "client", hello, serverNonce[:], clientNonce[:])
	if err := writeAll(conn, append(clientNonce[:], signature...)); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return fmt.Errorf("%w: %v", errAuthentication, err)
	}
	if !hmac.Equal(reply[:], proof(c, "server", hello, serverNonce[:], clientNonce[:])) {
		return errAuthentication
	}
	return conn.SetDeadline(time.Time{})
}

func authenticateServer(conn channel, c config) (byte, ticket, error) {
	var id ticket
	if err := conn.SetDeadline(time.Now().Add(authTimeout)); err != nil {
		return 0, id, err
	}
	var hello [len(versionMagic) + 1 + len(id)]byte
	if _, err := io.ReadFull(conn, hello[:]); err != nil {
		return 0, id, err
	}
	role := hello[len(versionMagic)]
	copy(id[:], hello[len(versionMagic)+1:])
	if string(hello[:len(versionMagic)]) != versionMagic ||
		(role != roleControl && role != roleData && role != rolePool) ||
		(role == rolePool && id != (ticket{})) ||
		(role == roleControl && !controlID(id, c)) || (role == roleData && c.mux()) {
		return 0, id, errAuthentication
	}
	var serverNonce [sha256.Size]byte
	var reply [2 * sha256.Size]byte
	if _, err := rand.Read(serverNonce[:]); err != nil {
		return 0, id, err
	}
	if err := writeAll(conn, serverNonce[:]); err != nil {
		return 0, id, err
	}
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return 0, id, err
	}
	clientNonce := reply[:sha256.Size]
	if !hmac.Equal(reply[sha256.Size:], proof(c, "client", hello[:], serverNonce[:], clientNonce)) {
		return 0, id, errAuthentication
	}
	if err := writeAll(conn, proof(c, "server", hello[:], serverNonce[:], clientNonce)); err != nil {
		return 0, id, err
	}
	return role, id, conn.SetDeadline(time.Time{})
}

// controlID: a control hello's id is zero but for its first byte, the mux carrier slot
// (below maxCarriers; an older client sends 0, an older server took only zero and so keeps
// slot 0 of a newer client).
func controlID(id ticket, c config) bool {
	slot := id[0]
	id[0] = 0
	return id == (ticket{}) && (slot == 0 || (c.mux() && int(slot) < maxCarriers))
}

func readByte(r io.Reader) (byte, error) {
	var b [1]byte
	_, err := io.ReadFull(r, b[:])
	return b[0], err
}

func routeHeader(r route) []byte {
	kind := byte(1)
	if r.Network == "udp" {
		kind = 2
	}
	return append([]byte{kind, byte(len(r.ID))}, r.ID...)
}

func readRoute(r io.Reader, routes map[string]route) (route, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return route{}, err
	}
	if (h[0] != 1 && h[0] != 2) || h[1] == 0 || h[1] > 64 {
		return route{}, errors.New("invalid route header")
	}
	var id [64]byte
	if _, err := io.ReadFull(r, id[:h[1]]); err != nil {
		return route{}, err
	}
	name := string(id[:h[1]])
	target, ok := routes[name]
	if !ok || (h[0] == 2) != (target.Network == "udp") {
		return route{}, nil
	}
	return target, nil
}

func writeFrame(w io.Writer, payload []byte) error {
	if len(payload) > maxDatagram {
		return errors.New("frame exceeds allowed size")
	}
	frame := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(frame, uint16(len(payload)))
	copy(frame[2:], payload)
	return writeAll(w, frame)
}

func readFrame(r io.Reader, buf []byte) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(header[:]))
	if size > len(buf) {
		return nil, errors.New("frame exceeds allowed size")
	}
	_, err := io.ReadFull(r, buf[:size])
	return buf[:size], err
}
