package configurations

import (
	"reflect"
	"testing"
)

func TestExtractServers(t *testing.T) {
	tests := []struct {
		name    string
		connStr string
		want    []ServerAddr
	}{
		{
			name:    "community value HOST with PROTOCOL=PROTOCOL does not panic",
			connStr: `(ADDRESS=(COMMUNITY=HOST)(PROTOCOL=PROTOCOL))`,
			want:    []ServerAddr{},
		},
		{
			name:    "community value PROTOCOL with PROTOCOL=HOST does not panic",
			connStr: `(ADDRESS=(COMMUNITY=PROTOCOL)(PROTOCOL=HOST))`,
			want:    []ServerAddr{},
		},
		{
			name:    "community value HOST with PROTOCOL=PORT does not panic",
			connStr: `(ADDRESS=(COMMUNITY=HOST)(PROTOCOL=PORT))`,
			want:    []ServerAddr{},
		},
		{
			name:    "community value HOST preserves HOST and PROTOCOL=tcps",
			connStr: `(DESCRIPTION=(ADDRESS=(HOST=db.internal)(COMMUNITY=HOST)(PROTOCOL=tcps))(CONNECT_DATA=(SID=orcl)))`,
			want: []ServerAddr{
				{Addr: "db.internal", Port: 1521, Protocol: "tcps"},
			},
		},
		{
			name:    "community value PORT preserves PORT and PROTOCOL",
			connStr: `(ADDRESS=(HOST=db.internal)(COMMUNITY=PORT)(PORT=2484)(PROTOCOL=tcps))`,
			want: []ServerAddr{
				{Addr: "db.internal", Port: 2484, Protocol: "tcps"},
			},
		},
		{
			name:    "standard community with all fields",
			connStr: `(DESCRIPTION=(ADDRESS=(COMMUNITY=tcp.world)(PROTOCOL=TCPS)(HOST=db.example.com)(PORT=2484))(CONNECT_DATA=(SERVICE_NAME=svc)))`,
			want: []ServerAddr{
				{Addr: "db.example.com", Port: 2484, Protocol: "TCPS"},
			},
		},
		{
			name:    "host named like keyword preserves protocol",
			connStr: `(ADDRESS=(HOST=PROTOCOL)(COMMUNITY=HOST)(PROTOCOL=tcps)(PORT=2484))`,
			want: []ServerAddr{
				{Addr: "PROTOCOL", Port: 2484, Protocol: "tcps"},
			},
		},
		{
			name:    "multiple addresses with and without community",
			connStr: `(DESCRIPTION=(ADDRESS_LIST=(ADDRESS=(COMMUNITY=HOST)(PROTOCOL=tcps)(HOST=node1.example.com)(PORT=2484))(ADDRESS=(PROTOCOL=tcp)(HOST=node2.example.com)(PORT=1521)))(CONNECT_DATA=(SERVICE_NAME=svc)))`,
			want: []ServerAddr{
				{Addr: "node1.example.com", Port: 2484, Protocol: "tcps"},
				{Addr: "node2.example.com", Port: 1521, Protocol: "tcp"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ExtractServers(tc.connStr)
			if err != nil {
				t.Fatalf("ExtractServers(%q) error = %v", tc.connStr, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ExtractServers(%q) = %+v, want %+v", tc.connStr, got, tc.want)
			}
		})
	}
}

func TestUpdateDatabaseInfoForRedirectKeepsTLSHostName(t *testing.T) {
	info := DatabaseInfo{}
	err := info.UpdateDatabaseInfo(`(DESCRIPTION=(ADDRESS=(PROTOCOL=TCPS)(HOST=scan.example.com)(PORT=2484))(CONNECT_DATA=(SERVICE_NAME=svc)))`)
	if err != nil {
		t.Fatalf("UpdateDatabaseInfo: %v", err)
	}
	if got := info.GetActiveServer(false).TLSHostName(); got != "scan.example.com" {
		t.Fatalf("TLSHostName before redirect = %q, want %q", got, "scan.example.com")
	}

	// A SCAN listener redirects to a node listener by IP address.
	err = info.UpdateDatabaseInfoForRedirect(
		`(ADDRESS=(PROTOCOL=TCPS)(HOST=10.0.0.42)(PORT=2484))`,
		`(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=svc)(INSTANCE_NAME=inst1)))`)
	if err != nil {
		t.Fatalf("UpdateDatabaseInfoForRedirect: %v", err)
	}
	info.ResetServerIndex()
	server := info.GetActiveServer(false)
	if server.Addr != "10.0.0.42" {
		t.Errorf("Addr after redirect = %q, want %q", server.Addr, "10.0.0.42")
	}
	if got := server.TLSHostName(); got != "scan.example.com" {
		t.Errorf("TLSHostName after redirect = %q, want %q", got, "scan.example.com")
	}

	// A second redirect keeps the host from the original descriptor.
	err = info.UpdateDatabaseInfoForRedirect(
		`(ADDRESS=(PROTOCOL=TCPS)(HOST=10.0.0.48)(PORT=2484))`,
		`(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=svc)))`)
	if err != nil {
		t.Fatalf("second UpdateDatabaseInfoForRedirect: %v", err)
	}
	info.ResetServerIndex()
	if got := info.GetActiveServer(false).TLSHostName(); got != "scan.example.com" {
		t.Errorf("TLSHostName after second redirect = %q, want %q", got, "scan.example.com")
	}
}

func TestTLSHostNameDefaultsToAddr(t *testing.T) {
	server := ServerAddr{Addr: "10.0.0.42", Port: 2484}
	if got := server.TLSHostName(); got != "10.0.0.42" {
		t.Errorf("TLSHostName() = %q, want %q", got, "10.0.0.42")
	}
}
