package tsapprove_test

// Tests for the Dafny-verified statement codec (P1, SPEC.md §7) through the
// generated Go package.  The properties under test are the ones the Dafny
// proofs establish; these tests confirm the compiled code exhibits them.

import (
	"bytes"
	"strings"
	"testing"

	"Statement"
	"dafny"
)

// seqNat converts a Go byte slice into a Dafny seq<nat> (a sequence of Int).
func seqNat(bs []byte) dafny.Sequence {
	vals := make([]interface{}, len(bs))
	for i, b := range bs {
		vals[i] = dafny.IntOfUint8(b)
	}
	return dafny.SeqOf(vals...)
}

// toBytes converts a Dafny seq<nat> back into a Go byte slice.
func toBytes(s dafny.Sequence) []byte {
	out := make([]byte, s.Cardinality())
	for i := range out {
		out[i] = s.Select(uint32(i)).(dafny.Int).Uint8()
	}
	return out
}

// seqString renders a Dafny sequence of characters as a Go string.
func seqString(s dafny.Sequence) string {
	var b []rune
	for i := uint32(0); i < s.Cardinality(); i++ {
		switch e := s.Select(i).(type) {
		case dafny.Char:
			b = append(b, rune(e))
		case dafny.CodePoint:
			b = append(b, rune(e))
		default:
			panic("seqString: non-character element")
		}
	}
	return string(b)
}

func sampleStatementWithReason(reason []byte) Statement.Statement {
	argv := dafny.SeqOf(
		seqNat([]byte("apt-get")),
		seqNat([]byte("upgrade")),
		seqNat([]byte("-y")),
	)
	env := dafny.SeqOf(
		dafny.TupleOf(seqNat([]byte("PATH")), seqNat([]byte("/usr/sbin:/usr/bin:/sbin:/bin"))),
		dafny.TupleOf(seqNat([]byte("LANG")), seqNat([]byte("C"))),
	)
	return Statement.Companion_Statement_.Create_Statement_(
		seqNat(bytes.Repeat([]byte{0x11}, 32)), // hostStableId
		seqNat(bytes.Repeat([]byte{0x22}, 16)), // approvalId
		seqNat(bytes.Repeat([]byte{0x33}, 16)), // nonce
		dafny.IntOfInt64(1700000000),           // issuedAt
		dafny.IntOfInt64(1700000300),           // expiresAt
		dafny.IntOfInt64(1000),                 // requesterUid
		argv,
		seqNat([]byte("/srv/app")),
		env,
		seqNat(reason),
	)
}

func sampleStatement() Statement.Statement {
	return sampleStatementWithReason([]byte("monthly patching"))
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	s := sampleStatement()
	if !Statement.Companion_Default___.Valid(s) {
		t.Fatal("sample statement must satisfy Valid")
	}
	b := Statement.Companion_Default___.Encode(s)
	got := Statement.Companion_Default___.Decode(b)
	if !got.Is_Some() {
		t.Fatalf("Decode(Encode(s)) = None; encoded %x", toBytes(b))
	}
	dec := got.Dtor_v().(Statement.Statement)
	if !dec.Equals(s) {
		t.Fatal("decoded statement differs from the original")
	}
	// Canonicality: the decoded value re-encodes to exactly the input.
	if !Statement.Companion_Default___.Encode(dec).Equals(b) {
		t.Fatal("re-encode of decoded statement differs from input")
	}
}

func TestDecodeRejectsTrailingByte(t *testing.T) {
	b := Statement.Companion_Default___.Encode(sampleStatement())
	longer := dafny.Companion_Sequence_.Concatenate(b, seqNat([]byte{0}))
	if Statement.Companion_Default___.Decode(longer).Is_Some() {
		t.Fatal("Decode accepted trailing bytes")
	}
}

func TestDecodeRejectsEveryProperPrefix(t *testing.T) {
	b := Statement.Companion_Default___.Encode(sampleStatement())
	for i := uint32(0); i < b.Cardinality(); i++ {
		if Statement.Companion_Default___.Decode(b.Take(i)).Is_Some() {
			t.Fatalf("Decode accepted a %d-byte prefix", i)
		}
	}
}

func TestDecodeRejectsCorruptedDomainSeparator(t *testing.T) {
	b := toBytes(Statement.Companion_Default___.Encode(sampleStatement()))
	b[0] ^= 0xff
	if Statement.Companion_Default___.Decode(seqNat(b)).Is_Some() {
		t.Fatal("Decode accepted a corrupted domain separator")
	}
}

func TestEncodeIsInjectiveOnSamples(t *testing.T) {
	s1 := sampleStatementWithReason([]byte("reason one"))
	s2 := sampleStatementWithReason([]byte("reason two"))
	if !Statement.Companion_Default___.Valid(s1) || !Statement.Companion_Default___.Valid(s2) {
		t.Fatal("samples must satisfy Valid")
	}
	if Statement.Companion_Default___.Encode(s1).Equals(Statement.Companion_Default___.Encode(s2)) {
		t.Fatal("distinct statements encoded identically")
	}
}

func TestRenderEscapesControlBytes(t *testing.T) {
	// The reason contains a newline and a backslash; both must be escaped so
	// the operator can see where each field begins and ends.
	s := sampleStatementWithReason([]byte("a\nb\\c"))
	out := seqString(Statement.Companion_Default___.Render(s))
	want := `a\nb\\c`
	if !strings.Contains(out, want) {
		t.Fatalf("Render did not escape control bytes: %q, want substring %q", out, want)
	}
}

// FuzzDecode checks the two properties that must hold for arbitrary bytes:
// Decode never panics, and anything it accepts is canonical (re-encodes to the
// exact input).
func FuzzDecode(f *testing.F) {
	f.Add(toBytes(Statement.Companion_Default___.Encode(sampleStatement())))
	f.Add([]byte("tsapprove/v1\x00"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		in := seqNat(data)
		got := Statement.Companion_Default___.Decode(in)
		if !got.Is_Some() {
			return
		}
		s := got.Dtor_v().(Statement.Statement)
		if !Statement.Companion_Default___.Encode(s).Equals(in) {
			t.Fatalf("Decode accepted non-canonical bytes: %x", data)
		}
	})
}
