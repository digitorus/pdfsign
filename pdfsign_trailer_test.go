package pdfsign_test

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pdfsign/verify"
)

// classicPDFWithTrailer is a one page pdf with a classic xref table and the given trailer dictionary text. The
// caller writes the dictionary in whatever spelling it wants to test.
func classicPDFWithTrailer(trailerDict string) []byte {
	bodies := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Count 1 /Kids [ 3 0 R ] >>",
		"<< /Type /Page /MediaBox [0 0 200 200] /Parent 2 0 R /Resources << >> >>",
		"<< /Title (classic) >>",
	}

	var buf bytes.Buffer

	buf.WriteString("%PDF-1.4\n")

	offsets := make([]int, len(bodies))

	for i, body := range bodies {
		offsets[i] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", i+1, body)
	}

	xref := buf.Len()

	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", len(bodies)+1)

	for _, offset := range offsets {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offset)
	}

	fmt.Fprintf(&buf, "trailer\n%s\nstartxref\n%d\n%%%%EOF\n", trailerDict, xref)

	return buf.Bytes()
}

// assertSealedTrailer checks that the sealed document is reachable from its last trailer: /Root is the new
// catalog, /Info is kept, /Size covers the new objects and the signature verifies.
func assertSealedTrailer(t *testing.T, original, sealed []byte) {
	t.Helper()

	if !bytes.HasPrefix(sealed, original) {
		t.Fatal("the signature changed the original bytes")
	}

	rdr, err := pdf.NewReader(bytes.NewReader(sealed), int64(len(sealed)))
	if err != nil {
		t.Fatal(err)
	}

	trailer := rdr.Trailer()

	if got := trailer.Key("Root").GetPtr().GetID(); got <= 4 {
		t.Errorf("trailer /Root points at object %d, which is not the catalog of the signature revision", got)
	}

	if got := trailer.Key("Info").GetPtr().GetID(); got != 4 {
		t.Errorf("trailer /Info = object %d, want 4", got)
	}

	if got := trailer.Key("Size").Int64(); got <= 5 {
		t.Errorf("trailer /Size = %d, want more than 5", got)
	}

	resp, err := verify.Verify(bytes.NewReader(sealed), int64(len(sealed)))
	if err != nil {
		t.Fatal(err)
	}

	if len(resp.Signers) != 1 || !resp.Signers[0].ValidSignature {
		t.Errorf("the signature must be valid, got %+v", resp.Signers)
	}
}

func TestClassicTrailerSpellings(t *testing.T) {
	spellings := map[string]string{
		"single spaces":      "<< /Size 5 /Root 1 0 R /Info 4 0 R >>",
		"two spaces":         "<< /Size  5 /Root  1  0  R /Info  4  0  R >>",
		"tabs":               "<< /Size\t5 /Root\t1\t0\tR /Info\t4\t0\tR >>",
		"value on own line":  "<<\n/Size\n5\n/Root\n1 0 R\n/Info\n4 0 R\n>>",
		"no space after key": "<</Size 5/Root 1 0 R/Info 4 0 R>>",
		"carriage returns":   "<<\r/Size 5\r/Root 1 0 R\r/Info 4 0 R\r>>",
		"with ID":            "<< /Size 5 /Root 1 0 R /Info 4 0 R /ID [<0123456789abcdef><0123456789abcdef>] >>",
	}

	for name, trailer := range spellings {
		t.Run(name, func(t *testing.T) {
			raw := classicPDFWithTrailer(trailer)

			assertSealedTrailer(t, raw, seal(t, raw))
		})
	}
}

func TestClassicTrailerKeepsIDAndInfoWhenSealedTwice(t *testing.T) {
	raw := classicPDFWithTrailer("<<  /Size  5  /Root  1 0 R  /Info 4 0 R /ID [<0123456789abcdef><fedcba9876543210>] >>")

	once := seal(t, raw)
	twice := seal(t, once)

	rdr, err := pdf.NewReader(bytes.NewReader(twice), int64(len(twice)))
	if err != nil {
		t.Fatal(err)
	}

	id := rdr.Trailer().Key("ID")
	if got := fmt.Sprintf("%x", id.Index(0).RawString()); got != "0123456789abcdef" {
		t.Errorf("trailer /ID[0] = %s after two seals", got)
	}

	if got := fmt.Sprintf("%x", id.Index(1).RawString()); got != "fedcba9876543210" {
		t.Errorf("trailer /ID[1] = %s after two seals", got)
	}

	if got := rdr.Trailer().Key("Info").GetPtr().GetID(); got != 4 {
		t.Errorf("trailer /Info = object %d after two seals, want 4", got)
	}

	resp, err := verify.Verify(bytes.NewReader(twice), int64(len(twice)))
	if err != nil {
		t.Fatal(err)
	}

	if len(resp.Signers) != 2 {
		t.Fatalf("got %d signers, want 2", len(resp.Signers))
	}

	for i, signer := range resp.Signers {
		if !signer.ValidSignature {
			t.Errorf("signature %d is not valid", i)
		}
	}
}
