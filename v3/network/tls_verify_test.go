package network

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sijms/go-ora/v3/configurations"
	"github.com/sijms/go-ora/v3/trace"
)

const (
	testCertCN = "oradb.example.internal"
	testCertDN = "CN=oradb.example.internal,O=Example"
)

type testIssued struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var testCertSerial atomic.Int64

// issueTestCert creates a certificate from tmpl, self-signed when parent is nil.
func issueTestCert(t *testing.T, tmpl *x509.Certificate, parent *testIssued) *testIssued {
	t.Helper()
	tmpl.SerialNumber = big.NewInt(testCertSerial.Add(1) + 100)
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = time.Now().Add(-time.Hour)
	}
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = time.Now().Add(time.Hour)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parentCert, parentKey := tmpl, key
	if parent != nil {
		parentCert, parentKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testIssued{cert: cert, key: key}
}

func testSubject(cn, org string) pkix.Name {
	return pkix.Name{CommonName: cn, Organization: []string{org}}
}

func testPool(certs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}

// handshakeWith runs a real TLS handshake against a server presenting leaf and
// returns any handshake error along with the SNI value received by the server.
func handshakeWith(t *testing.T, leaf *testIssued, cfg *tls.Config) (string, error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	sniCh := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			sniCh <- ""
			return
		}
		defer conn.Close()
		var gotSNI string
		srvCert := tls.Certificate{Certificate: [][]byte{leaf.cert.Raw}, PrivateKey: leaf.key}
		srv := tls.Server(conn, &tls.Config{
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				gotSNI = hello.ServerName
				return &tls.Config{Certificates: []tls.Certificate{srvCert}}, nil
			},
		})
		_ = srv.Handshake()
		sniCh <- gotSNI
	}()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	err = tls.Client(conn, cfg).Handshake()
	return <-sniCh, err
}

func clientConfig(host, serverCertDN string, roots *x509.CertPool, useVerifier bool) *tls.Config {
	cfg := &tls.Config{
		ServerName: serverNameForTLS(host, serverCertDN),
		RootCAs:    roots,
	}
	if useVerifier {
		installServerCertVerifier(cfg, serverCertDN)
	}
	return cfg
}

func TestServerCertVerifier(t *testing.T) {
	ca := issueTestCert(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "test-ca"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}, nil)
	otherCA := issueTestCert(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "other-ca"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}, nil)
	serverAuth := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}

	sanLeaf := issueTestCert(t, &x509.Certificate{Subject: testSubject(testCertCN, "Example"), DNSNames: []string{testCertCN}, ExtKeyUsage: serverAuth}, ca)
	sanLeafOtherOrg := issueTestCert(t, &x509.Certificate{Subject: testSubject(testCertCN, "Other"), DNSNames: []string{testCertCN}, ExtKeyUsage: serverAuth}, ca)
	sanLeafDifferentSAN := issueTestCert(t, &x509.Certificate{Subject: testSubject(testCertCN, "Example"), DNSNames: []string{"alias.example.internal"}, ExtKeyUsage: serverAuth}, ca)
	ipSANLeaf := issueTestCert(t, &x509.Certificate{Subject: testSubject(testCertCN, "Example"), IPAddresses: []net.IP{net.ParseIP("10.0.0.5")}, ExtKeyUsage: serverAuth}, ca)
	cnNotInSAN := issueTestCert(t, &x509.Certificate{Subject: testSubject(testCertCN, "Example"), DNSNames: []string{"other.example.internal"}, ExtKeyUsage: serverAuth}, ca)
	sanless := issueTestCert(t, &x509.Certificate{Subject: testSubject(testCertCN, "Example")}, nil)
	sanlessParens := issueTestCert(t, &x509.Certificate{Subject: testSubject("My ) Name", "Example")}, nil)
	sanlessFromCA := issueTestCert(t, &x509.Certificate{Subject: testSubject(testCertCN, "Example"), ExtKeyUsage: serverAuth}, ca)
	sanlessWildcard := issueTestCert(t, &x509.Certificate{Subject: testSubject("*.example.internal", "Example")}, nil)
	sanlessUntrusted := issueTestCert(t, &x509.Certificate{Subject: testSubject(testCertCN, "Example"), ExtKeyUsage: serverAuth}, otherCA)
	sanlessExpired := issueTestCert(t, &x509.Certificate{
		Subject: testSubject(testCertCN, "Example"), NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour),
	}, nil)
	sanlessClientAuth := issueTestCert(t, &x509.Certificate{Subject: testSubject(testCertCN, "Example"), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, ca)

	constrainedCA := issueTestCert(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "constrained-ca"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, PermittedDNSDomains: []string{"corp.example"},
	}, nil)
	sanlessOutsideConstraint := issueTestCert(t, &x509.Certificate{Subject: testSubject("db.other.example", "Example"), ExtKeyUsage: serverAuth}, constrainedCA)
	sanOutsideConstraint := issueTestCert(t, &x509.Certificate{Subject: testSubject("db.other.example", "Example"), DNSNames: []string{"db.other.example"}, ExtKeyUsage: serverAuth}, constrainedCA)

	otherNameSANLeaf := issueTestCert(t, &x509.Certificate{
		Subject: testSubject(testCertCN, "Example"), ExtKeyUsage: serverAuth,
		ExtraExtensions: []pkix.Extension{otherNameOnlySAN(t)},
	}, ca)

	const legacyCN = "legacy Common Name"
	for _, tc := range []struct {
		name               string
		leaf               *testIssued
		roots              *x509.CertPool
		host               string
		dn                 string
		wantErr            string // empty means the handshake must succeed
		wantHostname       bool   // the error must be an x509.HostnameError
		matchBuiltinSANErr bool   // when no DN is set on a SAN cert, error must match crypto/tls verbatim
	}{
		// SAN certificates without SSL_SERVER_CERT_DN: identical to crypto/tls.
		{"SAN cert, no DN, host matches SAN", sanLeaf, testPool(ca.cert), testCertCN, "", "", false, true},
		{"IP SAN cert, raw IP, no DN", ipSANLeaf, testPool(ca.cert), "10.0.0.5", "", "", false, true},
		{"SAN cert, raw IP without IP SAN", sanLeaf, testPool(ca.cert), "10.0.0.5", "", "doesn't contain any IP SANs", true, true},
		{"SAN cert, wrong host", sanLeaf, testPool(ca.cert), "wrong.example.internal", "", "certificate is valid for", true, true},
		{"SANs present, CN equals host but not in SAN", cnNotInSAN, testPool(ca.cert), testCertCN, "", "certificate is valid for", true, true},
		{"otherName-only SAN, no DN, host equals CN", otherNameSANLeaf, testPool(ca.cert), testCertCN, "", "not valid for any names", true, true},

		// SAN certificates with SSL_SERVER_CERT_DN: full Subject DN match.
		{"SAN cert, full DN, raw IP", sanLeaf, testPool(ca.cert), "10.0.0.5", testCertDN, "", false, false},
		{"SAN cert, full DN, case and spacing", sanLeaf, testPool(ca.cert), "10.0.0.5", " cn = ORADB.example.internal , o = example ", "", false, false},
		{"SAN cert, full DN matches Subject even when SAN differs", sanLeafDifferentSAN, testPool(ca.cert), "alias.example.internal", testCertDN, "", false, false},
		{"SAN cert, DN with wrong O rejected", sanLeafOtherOrg, testPool(ca.cert), "10.0.0.5", testCertDN, "does not match SSL_SERVER_CERT_DN", false, false},
		{"SAN cert, partial CN-only DN rejected", sanLeaf, testPool(ca.cert), "10.0.0.5", "CN=" + testCertCN, "does not match SSL_SERVER_CERT_DN", false, false},
		{"SAN cert, reversed DN order rejected", sanLeaf, testPool(ca.cert), "10.0.0.5", "O=Example,CN=" + testCertCN, "does not match SSL_SERVER_CERT_DN", false, false},
		{"SAN cert, slash DN fails closed", sanLeaf, testPool(ca.cert), testCertCN, "/O=Example/CN=" + testCertCN, "slash-separated", false, false},
		{"SAN cert, malformed DN fails closed", sanLeaf, testPool(ca.cert), testCertCN, `CN="unterminated`, "unterminated", false, false},
		{"SAN cert outside CA name constraint rejected even with matching DN", sanOutsideConstraint, testPool(constrainedCA.cert), "10.0.0.5", "CN=db.other.example,O=Example", "not permitted", false, false},

		// SAN-less certificates with SSL_SERVER_CERT_DN.
		{"SAN-less, exact DN", sanless, testPool(sanless.cert), "10.0.0.5", testCertDN, "", false, false},
		{"SAN-less, DN case and spacing", sanless, testPool(sanless.cert), "10.0.0.5", "cn=ORADB.example.internal, o=example", "", false, false},
		{"SAN-less, DN with escaped parens", sanlessParens, testPool(sanlessParens.cert), "10.0.0.5", `CN=My \) Name,O=Example`, "", false, false},
		{"SAN-less, DN reversed", sanless, testPool(sanless.cert), "10.0.0.5", "O=Example,CN=" + testCertCN, "does not match SSL_SERVER_CERT_DN", false, false},
		{"SAN-less, partial DN", sanless, testPool(sanless.cert), "10.0.0.5", "CN=" + testCertCN, "does not match SSL_SERVER_CERT_DN", false, false},
		{"SAN-less, slash DN", sanless, testPool(sanless.cert), "10.0.0.5", "/O=Example/CN=" + testCertCN, "slash-separated", false, false},
		{"SAN-less, DN with wrong CN", sanless, testPool(sanless.cert), "10.0.0.5", "CN=wrong.example.internal,O=Example", "does not match SSL_SERVER_CERT_DN", false, false},
		{"SAN-less from name-constrained CA, full DN", sanlessOutsideConstraint, testPool(constrainedCA.cert), "10.0.0.5", "CN=db.other.example,O=Example", "name-constrained CA", false, false},

		// SAN-less certificates without SSL_SERVER_CERT_DN: exact CN match.
		{"SAN-less, no DN, host equals CN", sanless, testPool(sanless.cert), testCertCN, "", "", false, false},
		{"SAN-less, no DN, host equals CN in upper case", sanless, testPool(sanless.cert), strings.ToUpper(testCertCN), "", "", false, false},
		{"SAN-less CA-issued, no DN, host equals CN", sanlessFromCA, testPool(ca.cert), testCertCN, "", "", false, false},
		{"SAN-less, no DN, other host", sanless, testPool(sanless.cert), "other.example.internal", "", "not valid for any names", true, false},
		{"SAN-less, no DN, raw IP", sanless, testPool(sanless.cert), "10.0.0.5", "", "doesn't contain any IP SANs", true, false},
		{"SAN-less wildcard CN", sanlessWildcard, testPool(sanlessWildcard.cert), "db.example.internal", "", legacyCN, true, false},
		{"SAN-less from name-constrained CA, no DN", sanlessOutsideConstraint, testPool(constrainedCA.cert), "db.other.example", "", legacyCN, true, false},

		// Chain, validity, and key usage checks still apply and are not masked.
		{"SAN-less, not in wallet", sanless, testPool(), testCertCN, "", "unknown authority", false, false},
		{"SAN-less, untrusted CA with DN", sanlessUntrusted, testPool(ca.cert), "10.0.0.5", testCertDN, "unknown authority", false, false},
		{"SAN-less, expired", sanlessExpired, testPool(sanlessExpired.cert), testCertCN, "", "expired", false, false},
		{"SAN-less, client auth only", sanlessClientAuth, testPool(ca.cert), testCertCN, "", "incompatible key usage", false, false},
	} {
		for _, maxVersion := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
			t.Run(fmt.Sprintf("%s/%s", tc.name, tls.VersionName(maxVersion)), func(t *testing.T) {
				cfg := clientConfig(tc.host, tc.dn, tc.roots, true)
				cfg.MaxVersion = maxVersion
				_, err := handshakeWith(t, tc.leaf, cfg)
				if tc.wantErr == "" {
					if err != nil {
						t.Errorf("handshake error = %v, want success", err)
					}
				} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("handshake error = %v, want error containing %q", err, tc.wantErr)
				}
				if err != nil && !strings.HasPrefix(err.Error(), "tls: failed to verify certificate") {
					t.Errorf("handshake error = %q, want the crypto/tls verification error prefix", err)
				}
				var hostnameErr x509.HostnameError
				if got := errors.As(err, &hostnameErr); got != tc.wantHostname {
					t.Errorf("errors.As(%v, x509.HostnameError) = %v, want %v", err, got, tc.wantHostname)
				}
				if tc.matchBuiltinSANErr {
					builtinCfg := clientConfig(tc.host, tc.dn, tc.roots, false)
					builtinCfg.MaxVersion = maxVersion
					_, builtinErr := handshakeWith(t, tc.leaf, builtinCfg)
					if fmt.Sprint(err) != fmt.Sprint(builtinErr) {
						t.Errorf("SAN certificate without DN: error = %v, crypto/tls error = %v; want identical", err, builtinErr)
					}
				}
			})
		}
	}
}

// otherNameOnlySAN returns a subjectAltName extension whose only entry is an
// otherName (a UPN), which crypto/x509 does not parse into any SAN field.
func otherNameOnlySAN(t *testing.T) pkix.Extension {
	t.Helper()
	type otherName struct {
		TypeID asn1.ObjectIdentifier
		Value  asn1.RawValue `asn1:"tag:0,explicit"`
	}
	upn, err := asn1.Marshal("user@example.internal")
	if err != nil {
		t.Fatal(err)
	}
	entry, err := asn1.MarshalWithParams(otherName{
		TypeID: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3},
		Value:  asn1.RawValue{FullBytes: upn},
	}, "tag:0")
	if err != nil {
		t.Fatal(err)
	}
	san, err := asn1.Marshal([]asn1.RawValue{{FullBytes: entry}})
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san}
}

func TestServerNameForTLS(t *testing.T) {
	tests := []struct {
		name         string
		hostName     string
		serverCertDN string
		want         string
	}{
		{
			name:         "DNS host preferred over DN CN",
			hostName:     "adb.us-ashburn-1.oraclecloud.com",
			serverCertDN: "CN=adwc.uscom-east-1.oraclecloud.com,O=Oracle Corporation",
			want:         "adb.us-ashburn-1.oraclecloud.com",
		},
		{
			name:         "raw IP uses non-IP CN from DN for SNI",
			hostName:     "10.20.10.192",
			serverCertDN: "CN=adb.us-ashburn-1.oraclecloud.com,O=Oracle Corporation",
			want:         "adb.us-ashburn-1.oraclecloud.com",
		},
		{
			name:         "raw IP without DN keeps raw IP",
			hostName:     "10.20.10.192",
			serverCertDN: "",
			want:         "10.20.10.192",
		},
		{
			name:         "raw IP with malformed DN keeps raw IP",
			hostName:     "10.20.10.192",
			serverCertDN: "/CN=adb.example.com",
			want:         "10.20.10.192",
		},
		{
			name:         "raw IP with IP CN keeps raw IP",
			hostName:     "10.20.10.192",
			serverCertDN: "CN=10.0.0.1,O=Example",
			want:         "10.20.10.192",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := serverNameForTLS(tc.hostName, tc.serverCertDN); got != tc.want {
				t.Errorf("serverNameForTLS(%q, %q) = %q, want %q", tc.hostName, tc.serverCertDN, got, tc.want)
			}
		})
	}
}

func TestInstallServerCertVerifierKeepsCallerVerification(t *testing.T) {
	skip := &tls.Config{InsecureSkipVerify: true}
	installServerCertVerifier(skip, "")
	if skip.VerifyConnection != nil {
		t.Error("installServerCertVerifier installed VerifyConnection on an InsecureSkipVerify config")
	}
	customConn := &tls.Config{VerifyConnection: func(tls.ConnectionState) error { return nil }}
	installServerCertVerifier(customConn, "")
	if customConn.InsecureSkipVerify {
		t.Error("installServerCertVerifier overrode a caller-provided VerifyConnection")
	}
	customPeer := &tls.Config{VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error { return nil }}
	installServerCertVerifier(customPeer, "")
	if customPeer.InsecureSkipVerify || customPeer.VerifyConnection != nil {
		t.Error("installServerCertVerifier overrode a caller-provided VerifyPeerCertificate")
	}
}

// negotiateWithLeaf runs Session.negotiate() against a server presenting leaf,
// after a SCAN-style redirect from initialHost to 10.0.0.42.
func negotiateWithLeaf(t *testing.T, leaf *testIssued, initialHost, serverCertDN string, useTLSConfig bool) (string, error) {
	t.Helper()
	pool := testPool(leaf.cert)
	connOption := &configurations.ConnectionConfig{
		DatabaseInfo: configurations.DatabaseInfo{
			Servers:         []configurations.ServerAddr{{Protocol: "TCPS", Addr: initialHost, Port: 2484}},
			ServiceName:     "svc",
			SSLServerCertDN: serverCertDN,
		},
		SessionInfo: configurations.SessionInfo{
			SessionDataUnitSize:   0xFFFF,
			TransportDataUnitSize: 0xFFFF,
			SSLVerify:             true,
		},
	}
	if useTLSConfig {
		connOption.TLSConfig = &tls.Config{RootCAs: pool}
	}
	if err := connOption.UpdateDatabaseInfoForRedirect(
		`(ADDRESS=(PROTOCOL=TCPS)(HOST=10.0.0.42)(PORT=2484))`,
		`(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=svc)))`); err != nil {
		t.Fatalf("UpdateDatabaseInfoForRedirect: %v", err)
	}
	connOption.ResetServerIndex()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	sniCh := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			sniCh <- ""
			return
		}
		defer conn.Close()
		var gotSNI string
		srvCert := tls.Certificate{Certificate: [][]byte{leaf.cert.Raw}, PrivateKey: leaf.key}
		srv := tls.Server(conn, &tls.Config{
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				gotSNI = hello.ServerName
				return &tls.Config{Certificates: []tls.Certificate{srvCert}}, nil
			},
		})
		_ = srv.Handshake()
		sniCh <- gotSNI
	}()
	clientConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()
	if err := clientConn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	session := NewSession(connOption, trace.NilTracer())
	session.conn = clientConn
	if !useTLSConfig {
		session.SSL.roots = pool
	}
	session.negotiate()
	err = session.sslConn.Handshake()
	return <-sniCh, err
}

func TestNegotiateWithSSLServerCertDNAndSANLess(t *testing.T) {
	sanlessDB := issueTestCert(t, &x509.Certificate{Subject: testSubject("db.example.com", "Example")}, nil)
	sanlessScan := issueTestCert(t, &x509.Certificate{Subject: testSubject("scan.example.com", "Example")}, nil)

	for _, useTLSConfig := range []bool{false, true} {
		mode := "wallet"
		if useTLSConfig {
			mode = "caller_tls_config"
		}
		t.Run(mode+"/SAN-less with matching SSL_SERVER_CERT_DN from raw IP sends CN as SNI", func(t *testing.T) {
			sni, err := negotiateWithLeaf(t, sanlessDB, "10.20.10.192", "CN=db.example.com,O=Example", useTLSConfig)
			if err != nil {
				t.Fatalf("TLS handshake failed: %v", err)
			}
			if sni != "db.example.com" {
				t.Errorf("ClientHello SNI = %q, want %q", sni, "db.example.com")
			}
		})
		t.Run(mode+"/SAN-less with mismatched SSL_SERVER_CERT_DN rejected", func(t *testing.T) {
			_, err := negotiateWithLeaf(t, sanlessDB, "scan.example.com", "CN=db.example.com,O=Other", useTLSConfig)
			if err == nil {
				t.Fatal("TLS handshake succeeded with mismatched SSL_SERVER_CERT_DN")
			}
		})
		t.Run(mode+"/SAN-less without DN matches original SCAN host", func(t *testing.T) {
			sni, err := negotiateWithLeaf(t, sanlessScan, "scan.example.com", "", useTLSConfig)
			if err != nil {
				t.Fatalf("TLS handshake failed: %v", err)
			}
			if sni != "scan.example.com" {
				t.Errorf("ClientHello SNI = %q, want %q", sni, "scan.example.com")
			}
		})
	}
}

func TestParseCertDN(t *testing.T) {
	cert := []dnAttribute{{"CN", "db,primary"}, {"O", "Example"}}
	for _, tc := range []struct {
		dn      string
		wantErr bool
		match   bool // whether the parsed DN equals cert
	}{
		{dn: `CN=db\,primary,O=Example`, match: true},
		{dn: `CN="db,primary",O=Example`, match: true},
		{dn: ` cn = DB\,PRIMARY , o = example `, match: true},
		{dn: `CN=db,primary,O=Example`, wantErr: true},
		{dn: `CN="db,primary,O=Example`, wantErr: true},
		{dn: `CN=db\,primary,O=Example\`, wantErr: true},
		{dn: `O=Example,CN=db\,primary`, match: false},
		{dn: `/O=Example/CN=db\,primary`, wantErr: true},
		{dn: ``, wantErr: true},
		{dn: `   `, wantErr: true},
		{dn: `=Example`, wantErr: true},
		{dn: `CN=db\,primary,,O=Example`, wantErr: true},
	} {
		got, err := parseCertDN(tc.dn)
		if (err != nil) != tc.wantErr {
			t.Errorf("parseCertDN(%q) error = %v, want error %v", tc.dn, err, tc.wantErr)
			continue
		}
		if err == nil && dnAttributesEqual(got, cert) != tc.match {
			t.Errorf("parseCertDN(%q) = %v; equals %v = %v, want %v", tc.dn, got, cert, !tc.match, tc.match)
		}
	}
}
