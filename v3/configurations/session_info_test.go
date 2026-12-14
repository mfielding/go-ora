package configurations

import "testing"

func TestUpdateSSLRefusesPlaintextDowngrade(t *testing.T) {
	tests := []struct {
		name      string
		si        SessionInfo
		server    *ServerAddr
		wantSSL   bool
		wantError bool
	}{
		{
			name:      "session protocol tcps rejects server protocol tcp",
			si:        SessionInfo{Protocol: "tcps", SSL: true},
			server:    &ServerAddr{Protocol: "tcp", Addr: "db.example.com", Port: 1521},
			wantSSL:   true,
			wantError: true,
		},
		{
			name:      "session protocol TCPS rejects server protocol TCP case-insensitively",
			si:        SessionInfo{Protocol: "TCPS", SSL: true},
			server:    &ServerAddr{Protocol: "TCP", Addr: "db.example.com", Port: 1521},
			wantSSL:   true,
			wantError: true,
		},
		{
			name:      "session protocol tcps accepts server protocol tcps",
			si:        SessionInfo{Protocol: "tcps", SSL: false},
			server:    &ServerAddr{Protocol: "TCPS", Addr: "db.example.com", Port: 2484},
			wantSSL:   true,
			wantError: false,
		},
		{
			name:      "session protocol tcps accepts server with empty protocol",
			si:        SessionInfo{Protocol: "tcps", SSL: false},
			server:    &ServerAddr{Protocol: "", Addr: "db.example.com", Port: 2484},
			wantSSL:   true,
			wantError: false,
		},
		{
			name:      "session protocol tcp allows server protocol tcps",
			si:        SessionInfo{Protocol: "tcp", SSL: false},
			server:    &ServerAddr{Protocol: "tcps", Addr: "db.example.com", Port: 2484},
			wantSSL:   true,
			wantError: false,
		},
		{
			name:      "session protocol tcp allows fallback to tcp server when SSL not required",
			si:        SessionInfo{Protocol: "tcp", SSL: true},
			server:    &ServerAddr{Protocol: "tcp", Addr: "fallback.example.com", Port: 1521},
			wantSSL:   false,
			wantError: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			si := tc.si
			err := si.UpdateSSL(tc.server)
			if tc.wantError {
				if err == nil {
					t.Fatalf("UpdateSSL(%+v) error = nil, want error", tc.server)
				}
			} else if err != nil {
				t.Fatalf("UpdateSSL(%+v) unexpected error = %v", tc.server, err)
			}
			if si.SSL != tc.wantSSL {
				t.Errorf("si.SSL = %v, want %v", si.SSL, tc.wantSSL)
			}
		})
	}
}

func TestParseConfigSSLTrueRejectsTCPDescriptor(t *testing.T) {
	cfg, err := ParseConfig(`oracle://user:pass@db.example.com:1521/svc?SSL=true&connStr=(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db.example.com)(PORT=1521))(CONNECT_DATA=(SERVICE_NAME=svc)))`)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if len(cfg.Servers) == 0 {
		t.Fatal("expected parsed server address")
	}
	if err := cfg.UpdateSSL(&cfg.Servers[0]); err == nil {
		t.Fatal("UpdateSSL succeeded for SSL=true with PROTOCOL=TCP server, want error")
	}
	if !cfg.SSL {
		t.Error("cfg.SSL was cleared on rejected downgrade, want true")
	}
}
