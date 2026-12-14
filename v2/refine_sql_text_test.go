package go_ora

import (
	"reflect"
	"testing"
)

func TestRefineSqlTextStateMachine(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "line comment with embedded single quote",
			input: "-- Oracle's built-in advisor\nSELECT 1 FROM DUAL",
			want:  "SELECT 1 FROM DUAL",
		},
		{
			name:  "line comment containing block comment opener",
			input: "-- comment with /* inside\nSELECT :p1 FROM DUAL",
			want:  "SELECT :p1 FROM DUAL",
		},
		{
			name:  "block comment with single quote and dashes",
			input: "/* Oracle's -- comment */SELECT 1 FROM DUAL",
			want:  "SELECT 1 FROM DUAL",
		},
		{
			name:  "double dash inside single-quoted literal",
			input: "SELECT '--', :p1 FROM DUAL",
			want:  "SELECT , :p1 FROM DUAL",
		},
		{
			name:  "block comment opener inside single-quoted literal",
			input: "SELECT '/*', :p1 FROM DUAL",
			want:  "SELECT , :p1 FROM DUAL",
		},
		{
			name:  "double dash and block comment inside double-quoted identifier",
			input: `SELECT "col--1", "col/*2", :p1 FROM t`,
			want:  "SELECT , , :p1 FROM t",
		},
		{
			name:  "doubled single-quote escape",
			input: "SELECT 'it''s :fake -- still string', :real FROM DUAL",
			want:  "SELECT , :real FROM DUAL",
		},
		{
			name:  "single apostrophe literal",
			input: "SELECT '''', :real FROM DUAL",
			want:  "SELECT , :real FROM DUAL",
		},
		{
			name:  "doubled double-quote escape",
			input: `SELECT "a""b:fake--c", :real FROM t`,
			want:  "SELECT , :real FROM t",
		},
		{
			name:  "backslash is not an escape in Oracle SQL",
			input: `SELECT 'C:\', :p1 FROM DUAL`,
			want:  "SELECT , :p1 FROM DUAL",
		},
		{
			name:  "arithmetic operators preserved in code",
			input: "SELECT a / b, c * d, e - f FROM t",
			want:  "SELECT a / b, c * d, e - f FROM t",
		},
		{
			name:  "q-quote paired square brackets",
			input: "SELECT q'[It's :fake -- not comment /* also not */]', :real FROM DUAL",
			want:  "SELECT , :real FROM DUAL",
		},
		{
			name:  "q-quote uppercase and braces",
			input: "SELECT Q'{O'Brien :fake}', :real FROM DUAL",
			want:  "SELECT , :real FROM DUAL",
		},
		{
			name:  "q-quote parentheses do not nest",
			input: "SELECT q'(a (b) :fake)', :real FROM DUAL",
			want:  "SELECT , :real FROM DUAL",
		},
		{
			name:  "q-quote angle brackets",
			input: "SELECT q'<a > b :fake>', :real FROM DUAL",
			want:  "SELECT , :real FROM DUAL",
		},
		{
			name:  "q-quote symmetric delimiter",
			input: "SELECT q'!It's :fake!', :real FROM DUAL",
			want:  "SELECT , :real FROM DUAL",
		},
		{
			name:  "nq-quote case variations",
			input: "SELECT nq'[a''b :f1]', NQ'{:f2}', nQ'!c!', Nq'<d>', :real FROM DUAL",
			want:  "SELECT , , , , :real FROM DUAL",
		},
		{
			name:  "q-quote multibyte UTF-8 delimiter",
			input: "SELECT q'§It's :fake§', :real FROM DUAL",
			want:  "SELECT , :real FROM DUAL",
		},
		{
			name:  "q-quote empty body",
			input: "SELECT q'[]', :real FROM DUAL",
			want:  "SELECT , :real FROM DUAL",
		},
		{
			name:  "q-quote ignored after identifier character",
			input: "SELECT fooq':fake', my_nq'[:fake2]', :real FROM DUAL",
			want:  "SELECT fooq , my_nq , :real FROM DUAL",
		},
		{
			name:  "q-quote whitespace delimiter falls back to regular quote",
			input: "SELECT q' ' FROM DUAL WHERE x = :real",
			want:  "SELECT q  FROM DUAL WHERE x = :real",
		},
		{
			name:  "unterminated single quote",
			input: "SELECT 'unterminated :fake",
			want:  "SELECT",
		},
		{
			name:  "unterminated double quote",
			input: `SELECT "unterminated :fake`,
			want:  "SELECT",
		},
		{
			name:  "unterminated q-quote",
			input: "SELECT q'[unterminated :fake",
			want:  "SELECT",
		},
		{
			name:  "unterminated block comment",
			input: "SELECT /* unterminated :fake",
			want:  "SELECT",
		},
		{
			name:  "trailing line comment without newline",
			input: "SELECT 1 -- trailing :fake",
			want:  "SELECT 1",
		},
		{
			name:  "line comment preserves newline between adjacent tokens",
			input: "UPDATE--comment\nt SET a = 1",
			want:  "UPDATE\nt SET a = 1",
		},
		{
			name:  "block comment preserves space between adjacent tokens",
			input: "SELECT/*comment*/1 FROM DUAL",
			want:  "SELECT 1 FROM DUAL",
		},
		{
			name:  "block comment inside leading parenthesis preserves SELECT prefix",
			input: "(/* comment */SELECT 1 FROM DUAL)",
			want:  "(SELECT 1 FROM DUAL)",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := refineSqlText(tc.input)
			if got != tc.want {
				t.Errorf("refineSqlText(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestParseQueryParametersNames(t *testing.T) {
	tests := []struct {
		name string
		sql  string
		want []string
	}{
		{
			name: "double dash in string literal does not hide later bind",
			sql:  "SELECT '--', :p1 FROM DUAL WHERE b = :p2",
			want: []string{"p1", "p2"},
		},
		{
			name: "q-quote suppresses embedded colon and preserves later bind",
			sql:  "SELECT q'[It's :not_a_bind]', :real_bind FROM DUAL",
			want: []string{"real_bind"},
		},
		{
			name: "nq-quote suppresses embedded colon and preserves later bind",
			sql:  "SELECT nq'{:fake1}' || q'!a'b :fake2!', :real FROM DUAL",
			want: []string{"real"},
		},
		{
			name: "backslash before closing quote does not swallow later bind",
			sql:  `SELECT 'C:\', :p1 FROM DUAL`,
			want: []string{"p1"},
		},
		{
			name: "block comment opener inside line comment does not swallow SQL",
			sql:  "-- note /* not a block comment\nSELECT :p1 FROM DUAL",
			want: []string{"p1"},
		},
		{
			name: "comment between bind and identifier does not merge bind name",
			sql:  "SELECT :a/*comment*/b, :c--comment\nd FROM DUAL",
			want: []string{"a", "c"},
		},
		{
			name: "unterminated q-quote suppresses trailing text",
			sql:  "SELECT :before, q'[unterminated :after",
			want: []string{"before"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseQueryParametersNames(tc.sql)
			if err != nil {
				t.Fatalf("parseQueryParametersNames(%q) error = %v", tc.sql, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("parseQueryParametersNames(%q) = %v, want %v", tc.sql, got, tc.want)
			}
		})
	}
}

func TestNewStmtClassification(t *testing.T) {
	tests := []struct {
		name          string
		sql           string
		wantType      StmtType
		wantHasReturn bool
	}{
		{
			name:          "leading line comment with block opener before SELECT",
			sql:           "-- lead /* comment\nSELECT 1 FROM DUAL",
			wantType:      SELECT,
			wantHasReturn: false,
		},
		{
			name:          "leading block comment inside parens before SELECT",
			sql:           "(/* comment */SELECT 1 FROM DUAL)",
			wantType:      SELECT,
			wantHasReturn: false,
		},
		{
			name:          "INSERT with double dash in string literal and RETURNING clause",
			sql:           "INSERT INTO t VALUES ('--') RETURNING id INTO :out",
			wantType:      DML,
			wantHasReturn: true,
		},
		{
			name:          "INSERT with q-quote literal and RETURNING clause",
			sql:           "INSERT INTO t VALUES (q'[it's -- ok]') RETURNING id INTO :out",
			wantType:      DML,
			wantHasReturn: true,
		},
		{
			name:          "UPDATE with inline block comment around RETURNING",
			sql:           "UPDATE--c\nt SET a = 1 RETURNING/*c*/id/*c*/INTO :out",
			wantType:      DML,
			wantHasReturn: true,
		},
		{
			name:          "RETURNING inside string literal is not a returning clause",
			sql:           "INSERT INTO t VALUES ('RETURNING id INTO :out')",
			wantType:      DML,
			wantHasReturn: false,
		},
		{
			name:          "PLSQL block after comment",
			sql:           "-- header 'quote'\nBEGIN NULL; END;",
			wantType:      PLSQL,
			wantHasReturn: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stmt := NewStmt(tc.sql, nil)
			if stmt.stmtType != tc.wantType {
				t.Errorf("NewStmt(%q).stmtType = %v, want %v", tc.sql, stmt.stmtType, tc.wantType)
			}
			if stmt._hasReturnClause != tc.wantHasReturn {
				t.Errorf("NewStmt(%q)._hasReturnClause = %v, want %v", tc.sql, stmt._hasReturnClause, tc.wantHasReturn)
			}
		})
	}
}
