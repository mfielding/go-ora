package configurations

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

type DialerContext interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

type SessionInfo struct {
	SSLVersion            string
	ConnectTimeout        time.Duration
	Timeout               time.Duration
	EnableOOB             bool
	UnixAddress           string
	TransportDataUnitSize uint32
	SessionDataUnitSize   uint32
	Protocol              string
	SSL                   bool
	SSLVerify             bool
	TLSConfig             *tls.Config
	Dialer                DialerContext
}

func (si *SessionInfo) RegisterDial(dialer func(ctx context.Context, network, address string) (net.Conn, error)) {
	if dialer != nil {
		var temp = &customDial{DialCtx: dialer}
		si.Dialer = temp
	} else {
		si.Dialer = nil
	}
}

type customDial struct {
	DialCtx func(ctx context.Context, network, address string) (net.Conn, error)
}

func (c *customDial) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return c.DialCtx(ctx, network, address)
}

func (si *SessionInfo) UpdateSSL(server *ServerAddr) error {
	if server != nil {
		if strings.EqualFold(server.Protocol, "tcps") {
			si.SSL = true
			return nil
		} else if strings.EqualFold(server.Protocol, "tcp") {
			if strings.EqualFold(si.Protocol, "tcps") {
				return errors.New("refusing to downgrade SSL/TCPS connection to plaintext TCP")
			}
			si.SSL = false
			return nil
		}
	}
	if strings.EqualFold(si.Protocol, "tcp") {
		si.SSL = false
	} else if strings.EqualFold(si.Protocol, "tcps") {
		si.SSL = true
	} else {
		return fmt.Errorf("unknown or missing protocol: %s", si.Protocol)
	}
	return nil
}
