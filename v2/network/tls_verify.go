package network

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// serverNameForTLS chooses the TLS ClientHello SNI value. A DNS connect host
// is preferred; if the connect host is a raw IP (which RFC 6066 excludes from
// SNI), a non-IP CN from SSL_SERVER_CERT_DN is used when available.
func serverNameForTLS(hostName, serverCertDN string) string {
	if hostName != "" && net.ParseIP(hostName) == nil {
		return hostName
	}
	if serverCertDN != "" {
		if attrs, err := parseCertDN(serverCertDN); err == nil {
			for _, attr := range attrs {
				if attr.key == "CN" && attr.value != "" && net.ParseIP(attr.value) == nil {
					return attr.value
				}
			}
		}
	}
	return hostName
}

// installServerCertVerifier replaces crypto/tls's built-in server certificate
// verification with an equivalent VerifyConnection callback and adds Oracle's
// certificate identity rules:
//   - When SSL_SERVER_CERT_DN is set: verifies chain, validity, and EKU, then
//     requires an ordered, case-insensitive full Subject DN match (matching
//     Oracle OCI, JDBC thin, and SQL*Plus). Malformed or slash-separated DNs
//     fail closed.
//   - When SSL_SERVER_CERT_DN is unset: runs standard x509.Verify against
//     cfg.ServerName. Only when that fails with x509.HostnameError on a
//     certificate with no subjectAltName extension at all (such as certificates
//     created by `orapki wallet add -self_signed`), it re-verifies chain,
//     validity, and EKU without a host name and accepts an exact
//     case-insensitive match of cfg.ServerName against the Subject CN (no
//     wildcards, never for IP addresses).
//
// SAN-less certificates are never accepted when any certificate in the verified
// chain carries name constraints, because crypto/x509 does not enforce name
// constraints on certificates without SANs. All verification errors are wrapped
// in *tls.CertificateVerificationError. Configs with InsecureSkipVerify,
// VerifyConnection, or VerifyPeerCertificate set are left unchanged.
func installServerCertVerifier(cfg *tls.Config, serverCertDN string) {
	if cfg.InsecureSkipVerify || cfg.VerifyConnection != nil || cfg.VerifyPeerCertificate != nil {
		return
	}
	serverName := cfg.ServerName
	roots := cfg.RootCAs
	now := cfg.Time
	cfg.InsecureSkipVerify = true // replaced by the equivalent check below
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if serverName == "" && serverCertDN == "" {
			// crypto/tls refuses to verify without a server name.
			return errors.New("tls: either ServerName or InsecureSkipVerify must be specified in the tls.Config")
		}
		var currentTime time.Time
		if now != nil {
			currentTime = now()
		}
		if err := verifyServerCertificate(cs.PeerCertificates, serverName, roots, currentTime, serverCertDN); err != nil {
			// Wrap the error as crypto/tls does, so callers see the same error
			// type and "tls: failed to verify certificate" message.
			return &tls.CertificateVerificationError{UnverifiedCertificates: cs.PeerCertificates, Err: err}
		}
		return nil
	}
}

func verifyServerCertificate(certs []*x509.Certificate, serverName string, roots *x509.CertPool, currentTime time.Time, serverCertDN string) error {
	if len(certs) == 0 {
		return errors.New("tls: server did not present a certificate")
	}
	leaf := certs[0]
	opts := x509.VerifyOptions{
		Roots:         roots,
		CurrentTime:   currentTime,
		Intermediates: x509.NewCertPool(),
	}
	for _, c := range certs[1:] {
		opts.Intermediates.AddCert(c)
	}

	if serverCertDN != "" {
		want, parseErr := parseCertDN(serverCertDN)
		if parseErr != nil {
			return parseErr
		}
		chains, chainErr := leaf.Verify(opts)
		if chainErr != nil {
			return chainErr
		}
		// Go does not apply name constraints to certificates without SANs, so
		// never accept a SAN-less certificate when an issuer constrains names.
		if !hasSubjectAltNameExtension(leaf) && chainsHaveNameConstraints(chains) {
			return errors.New("x509: cannot verify SAN-less certificate against name-constrained CA")
		}
		got := subjectAttributes(leaf)
		if !dnAttributesEqual(want, got) {
			return fmt.Errorf("x509: server certificate subject DN %q does not match SSL_SERVER_CERT_DN %q", formatDN(got), serverCertDN)
		}
		return nil
	}

	opts.DNSName = serverName
	_, err := leaf.Verify(opts)
	var hostnameErr x509.HostnameError
	if err == nil || !errors.As(err, &hostnameErr) || hasSubjectAltNameExtension(leaf) {
		return err
	}
	// The certificate has no SAN extension, so crypto/tls rejected it for the
	// host name only. Re-verify chain, validity, and EKU without a host name,
	// then apply Oracle's exact-CN rule for SAN-less listener certificates.
	opts.DNSName = ""
	chains, chainErr := leaf.Verify(opts)
	if chainErr != nil {
		return chainErr
	}
	if chainsHaveNameConstraints(chains) {
		return err
	}
	if net.ParseIP(serverName) != nil || leaf.Subject.CommonName == "" || !strings.EqualFold(leaf.Subject.CommonName, serverName) {
		return err
	}
	return nil
}

// hasSubjectAltNameExtension reports whether c has a SAN extension of any kind,
// including one with only otherName or directoryName entries, matching Go's
// legacy Common Name logic and RFC 6125.
func hasSubjectAltNameExtension(c *x509.Certificate) bool {
	for _, e := range c.Extensions {
		if e.Id.String() == "2.5.29.17" {
			return true
		}
	}
	return false
}

func chainsHaveNameConstraints(chains [][]*x509.Certificate) bool {
	for _, chain := range chains {
		for _, c := range chain {
			if c.PermittedDNSDomainsCritical ||
				len(c.PermittedDNSDomains)+len(c.ExcludedDNSDomains) > 0 ||
				len(c.PermittedIPRanges)+len(c.ExcludedIPRanges) > 0 ||
				len(c.PermittedEmailAddresses)+len(c.ExcludedEmailAddresses) > 0 ||
				len(c.PermittedURIDomains)+len(c.ExcludedURIDomains) > 0 {
				return true
			}
		}
	}
	return false
}

type dnAttribute struct{ key, value string }

var dnAttributeNames = map[string]string{
	"2.5.4.3":                    "CN",
	"2.5.4.5":                    "SERIALNUMBER",
	"2.5.4.6":                    "C",
	"2.5.4.7":                    "L",
	"2.5.4.8":                    "ST",
	"2.5.4.9":                    "STREET",
	"2.5.4.10":                   "O",
	"2.5.4.11":                   "OU",
	"2.5.4.17":                   "POSTALCODE",
	"0.9.2342.19200300.100.1.1":  "UID",
	"0.9.2342.19200300.100.1.25": "DC",
	"1.2.840.113549.1.9.1":       "EMAILADDRESS",
}

// subjectAttributes returns the certificate Subject in RFC 2253 display order
// (most specific first, e.g. CN=...,O=...,C=...).
func subjectAttributes(c *x509.Certificate) []dnAttribute {
	out := make([]dnAttribute, 0, len(c.Subject.Names))
	for i := len(c.Subject.Names) - 1; i >= 0; i-- {
		n := c.Subject.Names[i]
		key, ok := dnAttributeNames[n.Type.String()]
		if !ok {
			key = n.Type.String()
		}
		out = append(out, dnAttribute{key, fmt.Sprint(n.Value)})
	}
	return out
}

// parseCertDN parses a comma-separated SSL_SERVER_CERT_DN value. Slash-separated
// DNs are rejected, matching Oracle OCI and JDBC thin clients.
//
// Limitations, all of which can only cause a mismatch, never a false match:
// multi-valued RDNs are compared as a flat attribute list; attribute names other
// than the standard RFC 4514/Oracle names above must be given as OIDs; hex
// escapes (\2C) and BER-encoded (#...) values are not decoded.
func parseCertDN(dn string) ([]dnAttribute, error) {
	dn = strings.TrimSpace(dn)
	if dn == "" {
		return nil, errors.New("empty SSL_SERVER_CERT_DN")
	}
	if strings.HasPrefix(dn, "/") {
		return nil, errors.New("slash-separated SSL_SERVER_CERT_DN is not supported")
	}
	var out []dnAttribute
	var cur strings.Builder
	escaped, quoted := false, false
	flush := func() error {
		part := strings.TrimSpace(cur.String())
		cur.Reset()
		if part == "" {
			return errors.New("empty component in SSL_SERVER_CERT_DN")
		}
		k, v, ok := strings.Cut(part, "=")
		k = strings.ToUpper(strings.TrimSpace(k))
		if !ok || k == "" {
			return fmt.Errorf("malformed SSL_SERVER_CERT_DN component %q", part)
		}
		out = append(out, dnAttribute{k, strings.TrimSpace(v)})
		return nil
	}
	for _, r := range dn {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case r == '\\':
			escaped = true
		case r == '"':
			quoted = !quoted
		case r == ',' && !quoted:
			if err := flush(); err != nil {
				return nil, err
			}
		default:
			cur.WriteRune(r)
		}
	}
	if escaped || quoted {
		return nil, errors.New("unterminated escape or quote in SSL_SERVER_CERT_DN")
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

func dnAttributesEqual(a, b []dnAttribute) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].key != b[i].key || !strings.EqualFold(a[i].value, b[i].value) {
			return false
		}
	}
	return true
}

func formatDN(attrs []dnAttribute) string {
	parts := make([]string, len(attrs))
	for i, a := range attrs {
		parts[i] = a.key + "=" + a.value
	}
	return strings.Join(parts, ",")
}
