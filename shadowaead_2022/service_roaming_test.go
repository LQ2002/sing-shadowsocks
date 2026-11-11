package shadowaead_2022_test

import (
	"context"
	"crypto/rand"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Server UDP replies must follow the client's latest authenticated source
// address (NAT rebinding while the session is idle), and a replayed packet
// from another address must not move them.
func TestServiceUDPRoaming(t *testing.T) {
	for _, method := range []string{"2022-blake3-aes-128-gcm", "2022-blake3-chacha20-poly1305"} {
		method := method
		t.Run(method, func(t *testing.T) {
			testUDPRoaming(t, method)
		})
	}
}

// The multi-user service (identity header) shares the session type and the
// reply writer; it must roam the same way.
func TestMultiServiceUDPRoaming(t *testing.T) {
	method := "2022-blake3-aes-128-gcm"
	iPSK := make([]byte, 16)
	uPSK := make([]byte, 16)
	rand.Read(iPSK)
	rand.Read(uPSK)
	service, err := shadowaead_2022.NewMultiService[string](method, iPSK, 60, &echoHandler{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = service.UpdateUsers([]string{"user"}, [][]byte{uPSK}); err != nil {
		t.Fatal(err)
	}
	client, err := shadowaead_2022.New(method, [][]byte{iPSK, uPSK}, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkUDPRoaming(t, service, client)
}

type packetService interface {
	NewPacket(ctx context.Context, conn N.PacketConn, buffer *buf.Buffer, metadata M.Metadata) error
}

func testUDPRoaming(t *testing.T, method string) {
	keyLen := 16
	if method == "2022-blake3-chacha20-poly1305" {
		keyLen = 32
	}
	psk := make([]byte, keyLen)
	rand.Read(psk)

	service, err := shadowaead_2022.NewService(method, psk, 60, &echoHandler{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	client, err := shadowaead_2022.New(method, [][]byte{psk}, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkUDPRoaming(t, service, client)
}

func checkUDPRoaming(t *testing.T, service packetService, client shadowsocks.Method) {
	wire := newCaptureConn()
	clientConn := client.DialPacketConn(wire)
	server := &recordingPacketConn{out: make(chan sent, 16)}
	destination := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 443}

	addrA := M.ParseSocksaddr("10.0.0.1:40000")
	addrB := M.ParseSocksaddr("10.0.0.1:40001") // same host, port rebound by a NAT
	addrC := M.ParseSocksaddr("10.9.9.9:50000") // replay from elsewhere

	send := func(payload string) []byte {
		if _, err := clientConn.WriteTo([]byte(payload), destination); err != nil {
			t.Fatal(err)
		}
		return <-wire.written
	}
	deliver := func(packet []byte, source M.Socksaddr) error {
		buffer := buf.New()
		buffer.Write(packet)
		return service.NewPacket(context.Background(), server, buffer, M.Metadata{Source: source})
	}
	expectReply := func(want M.Socksaddr, payload string) {
		t.Helper()
		select {
		case r := <-server.out:
			if r.destination != want {
				t.Fatalf("reply %q went to %s, want %s", payload, r.destination, want)
			}
			// the client must be able to decrypt the reply
			wire.toRead <- r.data
			data := make([]byte, 2048)
			n, from, err := clientConn.ReadFrom(data)
			if err != nil {
				t.Fatal(err)
			}
			if string(data[:n]) != payload {
				t.Fatalf("reply payload %q, want %q", data[:n], payload)
			}
			if from.String() != destination.String() {
				t.Fatalf("reply from %s, want %s", from, destination)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no reply for %q", payload)
		}
	}

	p1 := send("one")
	if err := deliver(p1, addrA); err != nil {
		t.Fatal(err)
	}
	expectReply(addrA, "one")

	// The NAT rebinds: same session, new source port.
	if err := deliver(send("two"), addrB); err != nil {
		t.Fatal(err)
	}
	expectReply(addrB, "two")

	// A replay of the first packet from a third address is rejected and does
	// not move the reply address.
	if err := deliver(p1, addrC); err == nil {
		t.Fatal("replayed packet was accepted")
	}
	if err := deliver(send("three"), addrB); err != nil {
		t.Fatal(err)
	}
	expectReply(addrB, "three")

	// A forged packet (bad authentication tag) from a third address is
	// rejected too.
	forged := send("four")
	forged[len(forged)-1] ^= 0xff
	if err := deliver(forged, addrC); err == nil {
		t.Fatal("forged packet was accepted")
	}
	if err := deliver(send("five"), addrB); err != nil {
		t.Fatal(err)
	}
	expectReply(addrB, "five")
}

// echoHandler sends every packet back to where it was addressed.
type echoHandler struct{}

func (h *echoHandler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	return os.ErrInvalid
}

func (h *echoHandler) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata M.Metadata) error {
	for {
		packet := buf.New()
		destination, err := conn.ReadPacket(packet)
		if err != nil {
			packet.Release()
			return err
		}
		// leave front/rear room for the server's packet header and tag,
		// as sing-box's bufio copy does
		buffer := buf.NewSize(1024 + packet.Len() + 64)
		buffer.Resize(1024, 0)
		buffer.Write(packet.Bytes())
		packet.Release()
		if err = conn.WritePacket(buffer, destination); err != nil {
			return err
		}
	}
}

func (h *echoHandler) NewError(ctx context.Context, err error) {}

type sent struct {
	destination M.Socksaddr
	data        []byte
}

// recordingPacketConn stands in for the server's listening socket and
// records what the service writes to it.
type recordingPacketConn struct {
	out chan sent
}

func (c *recordingPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	select {}
}

func (c *recordingPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	c.out <- sent{destination, append([]byte(nil), buffer.Bytes()...)}
	return nil
}

func (c *recordingPacketConn) Close() error                       { return nil }
func (c *recordingPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (c *recordingPacketConn) SetDeadline(t time.Time) error      { return nil }
func (c *recordingPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *recordingPacketConn) SetWriteDeadline(t time.Time) error { return nil }

// captureConn is the client's connected UDP socket: writes are captured as
// whole datagrams, reads return datagrams queued by the test.
type captureConn struct {
	written chan []byte
	toRead  chan []byte
	once    sync.Once
}

func newCaptureConn() *captureConn {
	return &captureConn{written: make(chan []byte, 16), toRead: make(chan []byte, 16)}
}

func (c *captureConn) Write(p []byte) (int, error) {
	c.written <- append([]byte(nil), p...)
	return len(p), nil
}

func (c *captureConn) Read(p []byte) (int, error) {
	return copy(p, <-c.toRead), nil
}

func (c *captureConn) Close() error                       { return nil }
func (c *captureConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (c *captureConn) RemoteAddr() net.Addr               { return &net.UDPAddr{} }
func (c *captureConn) SetDeadline(t time.Time) error      { return nil }
func (c *captureConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *captureConn) SetWriteDeadline(t time.Time) error { return nil }
