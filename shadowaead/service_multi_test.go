package shadowaead_test

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Two users behind one source address (a NAT, or a relay) must not share a UDP
// session: the second user's packets would be handled as the first user's, and
// its replies encrypted with the first user's key.
func TestMultiServiceUDPUserIsolation(t *testing.T) {
	const method = "aes-128-gcm"
	users := []string{"alice", "bob"}
	handler := &userHandler{received: make(chan userPacket, 4)}
	service, err := shadowaead.NewMultiService[string](method, 60, handler)
	if err != nil {
		t.Fatal(err)
	}
	// passwords are the user names
	err = service.UpdateUsersWithPasswords(users, users)
	if err != nil {
		t.Fatal(err)
	}

	source := M.ParseSocksaddr("10.0.0.1:40000")
	destination := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 443}
	server := &replyConn{replies: make(chan []byte, 4)}
	for round := 0; round < 2; round++ {
		for _, user := range users {
			client, err := shadowaead.New(method, nil, user)
			if err != nil {
				t.Fatal(err)
			}
			wire := &datagramConn{written: make(chan []byte, 1), toRead: make(chan []byte, 1)}
			clientConn := client.DialPacketConn(wire)
			_, err = clientConn.WriteTo([]byte(user), destination)
			if err != nil {
				t.Fatal(err)
			}
			packet := buf.New()
			packet.Write(<-wire.written)
			err = service.NewPacket(context.Background(), server, packet, M.Metadata{Source: source})
			if err != nil {
				t.Fatal(err)
			}
			select {
			case received := <-handler.received:
				if received.user != user || received.payload != user {
					t.Fatalf("packet %q from %s handled as user %s", received.payload, user, received.user)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("packet not handled")
			}
			select {
			case reply := <-server.replies:
				wire.toRead <- reply
			case <-time.After(5 * time.Second):
				t.Fatal("no reply")
			}
			data := make([]byte, 2048)
			n, _, err := clientConn.ReadFrom(data)
			if err != nil {
				t.Fatalf("reply to %s: %v", user, err)
			}
			if string(data[:n]) != user {
				t.Fatalf("reply to %s: %q", user, data[:n])
			}
		}
	}
}

type userPacket struct {
	user    string
	payload string
}

// userHandler reports which user each packet is handled as, and echoes it.
type userHandler struct {
	received chan userPacket
}

func (h *userHandler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	return os.ErrInvalid
}

func (h *userHandler) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata M.Metadata) error {
	user, _ := auth.UserFromContext[string](ctx)
	for {
		packet := buf.New()
		destination, err := conn.ReadPacket(packet)
		if err != nil {
			packet.Release()
			return err
		}
		h.received <- userPacket{user, string(packet.Bytes())}
		reply := buf.NewSize(1024 + packet.Len() + 64)
		reply.Resize(1024, 0)
		reply.Write(packet.Bytes())
		packet.Release()
		err = conn.WritePacket(reply, destination)
		if err != nil {
			return err
		}
	}
}

func (h *userHandler) NewError(ctx context.Context, err error) {}

// replyConn stands in for the server's listening socket.
type replyConn struct {
	net.PacketConn
	replies chan []byte
}

func (c *replyConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	return M.Socksaddr{}, os.ErrInvalid
}

func (c *replyConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	c.replies <- append([]byte(nil), buffer.Bytes()...)
	return nil
}

// datagramConn is the client's connected UDP socket.
type datagramConn struct {
	net.Conn
	written chan []byte
	toRead  chan []byte
}

func (c *datagramConn) Write(p []byte) (int, error) {
	c.written <- append([]byte(nil), p...)
	return len(p), nil
}

func (c *datagramConn) Read(p []byte) (int, error) {
	return copy(p, <-c.toRead), nil
}
