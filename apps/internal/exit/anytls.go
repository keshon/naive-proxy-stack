package exit

import (
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-anytls"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

type anyTLSCredential [sha256.Size]byte

// AnyTLS authenticates sessions and forwards their streams to a private SOCKS
// listener that owns egress and UDP-over-TCP routing.
type AnyTLS struct {
	server  *anytls.MultiService[anyTLSCredential]
	backend *socks.Client
	allowed atomic.Pointer[map[anyTLSCredential]struct{}]
}

func NewAnyTLS(backend string) (*AnyTLS, error) {
	host, port, err := net.SplitHostPort(backend)
	if err != nil || host == "" || port == "" {
		return nil, errors.New("anytls needs a private socks host and port")
	}
	address := M.ParseSocksaddr(backend)
	if !address.IsValid() || address.Port == 0 {
		return nil, errors.New("invalid anytls socks address")
	}

	adapter := &AnyTLS{backend: socks.NewClient(N.SystemDialer, address, socks.Version5, "", "")}
	adapter.server, err = anytls.NewMultiService[anyTLSCredential](anytls.ServiceOptions{Handler: adapter})
	if err != nil {
		return nil, err
	}
	return adapter, nil
}

func (a *AnyTLS) Apply(_ context.Context, users map[string]string) error {
	keys := make([]anyTLSCredential, 0, len(users))
	passwords := make([]string, 0, len(users))
	allowed := make(map[anyTLSCredential]struct{}, len(users))
	for login, password := range users {
		key := anyTLSCredential(sha256.Sum256([]byte(login + "\x00" + password)))
		keys = append(keys, key)
		passwords = append(passwords, password)
		allowed[key] = struct{}{}
	}

	// New streams on already authenticated sessions must see revocations.
	a.allowed.Store(&allowed)
	return a.server.UpdateUsers(keys, passwords)
}

// Serve owns listener and waits for accepted sessions to close on cancellation.
func (a *AnyTLS) Serve(ctx context.Context, listener net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	stopListener := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stopListener()
	defer listener.Close()
	var sessions sync.WaitGroup
	defer func() {
		cancel()
		sessions.Wait()
	}()

	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		sessions.Go(func() {
			defer conn.Close()
			stopConn := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stopConn()
			source := M.SocksaddrFromNet(conn.RemoteAddr())
			// A handshake failure ends only this session.
			_ = a.server.NewConnection(ctx, conn, source, nil)
		})
	}
}

func (a *AnyTLS) NewConnectionEx(ctx context.Context, stream net.Conn, _, destination M.Socksaddr, _ N.CloseHandlerFunc) {
	defer stream.Close()
	key, known := auth.UserFromContext[anyTLSCredential](ctx)
	allowed := a.allowed.Load()
	if !known || allowed == nil {
		return
	}
	_, permitted := (*allowed)[key]
	if !permitted {
		return
	}
	peer, err := a.backend.DialContext(ctx, N.NetworkTCP, destination)
	if err != nil {
		return
	}
	defer peer.Close()
	// The stream ends when either peer closes or the listener shuts down.
	_ = bufio.CopyConn(ctx, stream, peer)
}
