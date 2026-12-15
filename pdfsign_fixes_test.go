package pdfsign_test

import (
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/pdfsign"
	"github.com/digitorus/pdfsign/revocation"
	"github.com/digitorus/pdfsign/verify"
)

// seal appends a signature to raw and sets /Keywords in the same revision, the way eduSeal does.
func seal(t *testing.T, raw []byte) []byte {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pdfsign test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	doc, err := pdfsign.Open(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}

	if err := doc.SetInfo("Keywords", "transaction_id:tx-1"); err != nil {
		t.Fatal(err)
	}

	doc.Sign(key, cert).RevocationFunction(func(_, _ *x509.Certificate, _ *revocation.InfoArchival) error { return nil })

	var out bytes.Buffer
	if _, err := doc.Write(&out); err != nil {
		t.Fatal(err)
	}

	return out.Bytes()
}

// classicPDF is a one page pdf with a classic xref table. Object 4, the /Info dictionary, has the given generation.
func classicPDF(infoGeneration int, subject string) []byte {
	bodies := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Count 1 /Kids [ 3 0 R ] >>",
		"<< /Type /Page /MediaBox [0 0 200 200] /Parent 2 0 R /Resources << >> >>",
		"<< /Title (classic) /Subject (" + subject + ") >>",
	}

	var buf bytes.Buffer

	buf.WriteString("%PDF-1.4\n")

	offsets := make([]int, len(bodies))

	for i, body := range bodies {
		generation := 0
		if i == 3 {
			generation = infoGeneration
		}

		offsets[i] = buf.Len()
		fmt.Fprintf(&buf, "%d %d obj\n%s\nendobj\n", i+1, generation, body)
	}

	xref := buf.Len()

	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", len(bodies)+1)

	for i, offset := range offsets {
		generation := 0
		if i == 3 {
			generation = infoGeneration
		}

		fmt.Fprintf(&buf, "%010d %05d n \n", offset, generation)
	}

	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R /Info 4 %d R >>\nstartxref\n%d\n%%%%EOF\n", len(bodies)+1, infoGeneration, xref)

	return buf.Bytes()
}

// xrefStreamPDF is a one page pdf with a cross-reference stream. Object 5, the /Info dictionary, has generation 1.
func xrefStreamPDF() []byte {
	var buf bytes.Buffer

	buf.WriteString("%PDF-1.5\n")

	type object struct {
		id, generation int
		body           string
	}

	objects := []object{
		{1, 0, "<< /Type /Catalog /Pages 2 0 R >>"},
		{2, 0, "<< /Type /Pages /Count 1 /Kids [ 3 0 R ] >>"},
		{3, 0, "<< /Type /Page /MediaBox [0 0 200 200] /Parent 2 0 R /Resources << >> >>"},
		{5, 1, "<< /Title (xref stream) >>"},
	}

	offsets := map[int]int{}
	generations := map[int]int{}

	for _, o := range objects {
		offsets[o.id], generations[o.id] = buf.Len(), o.generation
		fmt.Fprintf(&buf, "%d %d obj\n%s\nendobj\n", o.id, o.generation, o.body)
	}

	xrefOffset := buf.Len()

	var rows bytes.Buffer

	row := func(kind byte, offset, generation int) {
		rows.WriteByte(kind)
		_ = binary.Write(&rows, binary.BigEndian, uint32(offset))
		rows.WriteByte(byte(generation))
	}

	row(0, 0, 255) // object 0, free

	for id := 1; id <= 5; id++ {
		if _, ok := offsets[id]; !ok {
			row(0, 0, 0) // object 4, free
			continue
		}

		row(1, offsets[id], generations[id])
	}

	row(1, xrefOffset, 0) // object 6, this stream

	var packed bytes.Buffer

	w := zlib.NewWriter(&packed)
	_, _ = w.Write(rows.Bytes())
	_ = w.Close()

	fmt.Fprintf(&buf, "6 0 obj\n<< /Type /XRef /W [1 4 1] /Size 7 /Root 1 0 R /Info 5 1 R /Filter /FlateDecode /Length %d >>\nstream\n", packed.Len())
	buf.Write(packed.Bytes())
	buf.WriteString("\nendstream\nendobj\n")
	fmt.Fprintf(&buf, "startxref\n%d\n%%%%EOF\n", xrefOffset)

	return buf.Bytes()
}

func TestUpdatedObjectKeepsItsGenerationInXrefTable(t *testing.T) {
	raw := classicPDF(1, "plain")
	tail := seal(t, raw)[len(raw):]

	if !bytes.Contains(tail, []byte("\n4 1 obj\n")) {
		t.Errorf("the update must rewrite object 4 as \"4 1 obj\"")
	}

	if bytes.Contains(tail, []byte("\n4 0 obj\n")) {
		t.Errorf("the update wrote object 4 with generation 0, but the file references it as \"4 1 R\"")
	}

	if !regexp.MustCompile(`(?m)^4 1\r?\n\d{10} 00001 n`).Match(tail) {
		t.Errorf("the xref entry of object 4 must have generation 00001")
	}

	if !bytes.Contains(tail, []byte("/Info 4 1 R")) {
		t.Errorf("the new trailer must keep \"/Info 4 1 R\"")
	}
}

func TestUpdatedObjectKeepsItsGenerationInXrefStream(t *testing.T) {
	raw := xrefStreamPDF()
	tail := seal(t, raw)[len(raw):]

	if !bytes.Contains(tail, []byte("\n5 1 obj\n")) {
		t.Fatalf("the update must rewrite object 5 as \"5 1 obj\"")
	}

	start := bytes.LastIndex(tail, []byte("/Type /XRef"))
	if start < 0 {
		t.Fatal("no xref stream in the update")
	}

	dict := string(tail[start:])

	index := regexp.MustCompile(`/Index \[ ?(\d+) (\d+)`).FindStringSubmatch(dict)
	if index == nil || index[1] != "5" || index[2] != "1" {
		t.Fatalf("the first /Index subsection must be object 5, got %v", index)
	}

	begin := strings.Index(dict, "stream\n") + len("stream\n")
	end := strings.Index(dict, "\nendstream")

	r, err := zlib.NewReader(strings.NewReader(dict[begin:end]))
	if err != nil {
		t.Fatal(err)
	}

	rows, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}

	if len(rows) < 6 || rows[0] != 1 || rows[5] != 1 {
		t.Errorf("the entry of the updated object 5 must be type 1 with generation 1, got % x", rows[:6])
	}
}

func TestPlaceholderTextInTheInputIsNotTheSignaturePlaceholder(t *testing.T) {
	// The text of both placeholders, in a string of the /Info dictionary that the update copies.
	subject := "/ByteRange[0 ********** ********** **********] /Contents<" + strings.Repeat("0", 12000) + ">"

	raw := classicPDF(0, subject)
	sealed := seal(t, raw)

	if !bytes.HasPrefix(sealed, raw) {
		t.Fatal("the signature changed the original bytes")
	}

	resp, err := verify.Verify(bytes.NewReader(sealed), int64(len(sealed)))
	if err != nil {
		t.Fatal(err)
	}

	if len(resp.Signers) != 1 || !resp.Signers[0].ValidSignature {
		t.Errorf("the signature must be valid, got %+v", resp.Signers)
	}
}
