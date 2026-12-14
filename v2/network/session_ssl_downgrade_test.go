package network

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sijms/go-ora/v2/configurations"
	"github.com/sijms/go-ora/v2/trace"
)

func readMockTNSPacket(conn net.Conn) (uint16, error) {
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return 0, err
	}
	pktLen := binary.BigEndian.Uint16(hdr[0:2])
	if pktLen > 8 {
		body := make([]byte, pktLen-8)
		if _, err := io.ReadFull(conn, body); err != nil {
			return 0, err
		}
	}
	return pktLen, nil
}

func readMockConnect(conn net.Conn) error {
	pktLen, err := readMockTNSPacket(conn)
	if err != nil {
		return err
	}
	if pktLen == 70 {
		_, err = readMockTNSPacket(conn)
		return err
	}
	return nil
}

func buildMockRedirectPacket(redirectAddr, reconnectData string) []byte {
	payload := append([]byte(redirectAddr), 0)
	payload = append(payload, []byte(reconnectData)...)
	totalLen := 10 + len(payload)
	pkt := make([]byte, 10, totalLen)
	binary.BigEndian.PutUint16(pkt[0:2], uint16(totalLen))
	pkt[4] = byte(REDIRECT)
	pkt[5] = 2
	binary.BigEndian.PutUint16(pkt[8:10], uint16(len(payload)))
	return append(pkt, payload...)
}

func buildMockAcceptPacket() []byte {
	pkt := make([]byte, 40)
	binary.BigEndian.PutUint16(pkt[0:2], 40)
	pkt[4] = byte(ACCEPT)
	binary.BigEndian.PutUint16(pkt[8:10], 318)
	binary.BigEndian.PutUint16(pkt[12:14], 0xFFFF)
	binary.BigEndian.PutUint16(pkt[14:16], 0xFFFF)
	binary.BigEndian.PutUint16(pkt[18:20], 0)
	binary.BigEndian.PutUint16(pkt[20:22], 40)
	binary.BigEndian.PutUint32(pkt[32:36], 0xFFFF)
	binary.BigEndian.PutUint32(pkt[36:40], 0xFFFF)
	return pkt
}

func startMockTNSServer(t *testing.T, tlsCfg *tls.Config, reply []byte) (string, *atomic.Bool) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var accepted atomic.Bool
	go func() {
		rawConn, err := ln.Accept()
		if err != nil {
			return
		}
		accepted.Store(true)
		defer rawConn.Close()
		_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))

		conn := rawConn
		if tlsCfg != nil {
			tlsConn := tls.Server(rawConn, tlsCfg)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
		}
		if err := readMockConnect(conn); err != nil {
			return
		}
		_, _ = conn.Write(reply)
	}()
	return ln.Addr().String(), &accepted
}

func TestConnectRejectsTLSRedirectDowngrade(t *testing.T) {
	pool, serverCert := newTestCertificate(t, "scan.example.com")
	serverTLS := &tls.Config{Certificates: []tls.Certificate{serverCert}}

	tests := []struct {
		name            string
		sessionProtocol string
		redirectFormat  func(port string) string
	}{
		{
			name:            "redirect to explicit PROTOCOL=TCP",
			sessionProtocol: "tcp",
			redirectFormat: func(port string) string {
				return fmt.Sprintf("(ADDRESS=(PROTOCOL=TCP)(HOST=127.0.0.1)(PORT=%s))", port)
			},
		},
		{
			name:            "redirect omitting PROTOCOL when session protocol is tcp",
			sessionProtocol: "tcp",
			redirectFormat: func(port string) string {
				return fmt.Sprintf("(ADDRESS=(HOST=127.0.0.1)(PORT=%s))", port)
			},
		},
		{
			name:            "redirect with mixed TCPS and TCP addresses",
			sessionProtocol: "tcps",
			redirectFormat: func(port string) string {
				return fmt.Sprintf("(ADDRESS_LIST=(ADDRESS=(PROTOCOL=TCPS)(HOST=127.0.0.1)(PORT=%s))(ADDRESS=(PROTOCOL=TCP)(HOST=127.0.0.1)(PORT=%s)))", port, port)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			targetAddr, targetDialed := startMockTNSServer(t, nil, buildMockAcceptPacket())
			_, targetPort, err := net.SplitHostPort(targetAddr)
			if err != nil {
				t.Fatal(err)
			}

			redirectPkt := buildMockRedirectPacket(
				tc.redirectFormat(targetPort),
				`(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=svc)))`,
			)
			firstAddr, _ := startMockTNSServer(t, serverTLS, redirectPkt)

			connOption := &configurations.ConnectionConfig{
				DatabaseInfo: configurations.DatabaseInfo{
					Servers: []configurations.ServerAddr{
						{Protocol: "TCPS", Addr: "scan.example.com", Port: 2484},
					},
					ServiceName: "svc",
				},
				SessionInfo: configurations.SessionInfo{
					Protocol:              tc.sessionProtocol,
					SessionDataUnitSize:   0xFFFF,
					TransportDataUnitSize: 0xFFFF,
					SSLVerify:             true,
					TLSConfig:             &tls.Config{RootCAs: pool},
				},
			}
			connOption.RegisterDial(func(ctx context.Context, network, address string) (net.Conn, error) {
				if address == "scan.example.com:2484" {
					address = firstAddr
				}
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
			})

			session := NewSession(connOption, trace.NilTracer())
			defer session.Disconnect()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err = session.Connect(ctx)
			if err == nil {
				t.Fatal("Connect succeeded across TLS-to-plaintext redirect, want error")
			}
			if !strings.Contains(strings.ToLower(err.Error()), "downgrade") {
				t.Errorf("Connect error = %v, want downgrade error", err)
			}
			if targetDialed.Load() {
				t.Error("client dialed plaintext redirect target after refusing downgrade")
			}
		})
	}
}

func TestConnectAllowsTLSRedirectOverTCPS(t *testing.T) {
	pool, serverCert := newTestCertificate(t, "scan.example.com")
	serverTLS := &tls.Config{Certificates: []tls.Certificate{serverCert}}

	tests := []struct {
		name            string
		sessionProtocol string
		redirectFormat  func(port string) string
	}{
		{
			name:            "redirect with explicit PROTOCOL=TCPS",
			sessionProtocol: "tcp",
			redirectFormat: func(port string) string {
				return fmt.Sprintf("(ADDRESS=(PROTOCOL=TCPS)(HOST=127.0.0.1)(PORT=%s))", port)
			},
		},
		{
			name:            "redirect omitting PROTOCOL when session protocol is tcps",
			sessionProtocol: "tcps",
			redirectFormat: func(port string) string {
				return fmt.Sprintf("(ADDRESS=(HOST=127.0.0.1)(PORT=%s))", port)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			targetAddr, targetAccepted := startMockTNSServer(t, serverTLS, buildMockAcceptPacket())
			_, targetPort, err := net.SplitHostPort(targetAddr)
			if err != nil {
				t.Fatal(err)
			}

			redirectPkt := buildMockRedirectPacket(
				tc.redirectFormat(targetPort),
				`(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=svc)))`,
			)
			firstAddr, _ := startMockTNSServer(t, serverTLS, redirectPkt)

			connOption := &configurations.ConnectionConfig{
				DatabaseInfo: configurations.DatabaseInfo{
					Servers: []configurations.ServerAddr{
						{Protocol: "TCPS", Addr: "scan.example.com", Port: 2484},
					},
					ServiceName: "svc",
				},
				SessionInfo: configurations.SessionInfo{
					Protocol:              tc.sessionProtocol,
					SessionDataUnitSize:   0xFFFF,
					TransportDataUnitSize: 0xFFFF,
					SSLVerify:             true,
					TLSConfig:             &tls.Config{RootCAs: pool},
				},
			}
			connOption.RegisterDial(func(ctx context.Context, network, address string) (net.Conn, error) {
				if address == "scan.example.com:2484" {
					address = firstAddr
				}
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
			})

			session := NewSession(connOption, trace.NilTracer())
			defer session.Disconnect()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := session.Connect(ctx); err != nil {
				t.Fatalf("Connect over TCPS redirect failed: %v", err)
			}
			if !targetAccepted.Load() {
				t.Error("expected redirected TLS server to accept connection")
			}
			if !connOption.SSL {
				t.Error("connOption.SSL = false after TCPS redirect, want true")
			}
		})
	}
}

func TestConnectAllowsPlaintextRedirect(t *testing.T) {
	targetAddr, targetAccepted := startMockTNSServer(t, nil, buildMockAcceptPacket())
	_, targetPort, err := net.SplitHostPort(targetAddr)
	if err != nil {
		t.Fatal(err)
	}

	redirectPkt := buildMockRedirectPacket(
		fmt.Sprintf("(ADDRESS=(PROTOCOL=TCP)(HOST=127.0.0.1)(PORT=%s))", targetPort),
		`(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=svc)))`,
	)
	firstAddr, _ := startMockTNSServer(t, nil, redirectPkt)

	connOption := &configurations.ConnectionConfig{
		DatabaseInfo: configurations.DatabaseInfo{
			Servers: []configurations.ServerAddr{
				{Protocol: "TCP", Addr: "db.example.com", Port: 1521},
			},
			ServiceName: "svc",
		},
		SessionInfo: configurations.SessionInfo{
			Protocol:              "tcp",
			SessionDataUnitSize:   0xFFFF,
			TransportDataUnitSize: 0xFFFF,
		},
	}
	connOption.RegisterDial(func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == "db.example.com:1521" {
			address = firstAddr
		}
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
	})

	session := NewSession(connOption, trace.NilTracer())
	defer session.Disconnect()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := session.Connect(ctx); err != nil {
		t.Fatalf("Connect over plaintext TCP redirect failed: %v", err)
	}
	if !targetAccepted.Load() {
		t.Error("expected redirected TCP server to accept connection")
	}
}
