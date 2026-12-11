package pdfsign

import (
	"bytes"
	"regexp"
	"strconv"
	"testing"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pdfsign/internal/testpdf"
	"github.com/digitorus/pdfsign/internal/testpki"
)

var byteRangePattern = regexp.MustCompile(`/ByteRange\s*\[\s*0\s+(\d+)\s+(\d+)\s+(\d+)\s*\]`)

// infoEntries returns the text of every entry of the trailer's /Info.
func infoEntries(t *testing.T, doc *Document) map[string]string {
	t.Helper()

	info := doc.rdr.Trailer().Key("Info")
	if info.Kind() != pdf.Dict {
		t.Fatalf("trailer has no /Info dictionary")
	}
	entries := make(map[string]string)
	for _, key := range info.Keys() {
		entries[key] = info.Key(key).Text()
	}
	return entries
}

func openBytes(t *testing.T, b []byte, password string) *Document {
	t.Helper()

	doc, err := OpenWithPassword(bytes.NewReader(b), int64(len(b)), password)
	if err != nil {
		t.Fatalf("open signed document: %v", err)
	}
	return doc
}

func TestSetInfo(t *testing.T) {
	pki := testpki.NewTestPKI(t)
	pki.StartCRLServer()
	defer pki.Close()
	key, cert := pki.IssueLeaf("Info User")

	const keywords = "txn-123 (a) b\\c"

	for _, tc := range []struct {
		name     string
		file     string
		password string
	}{
		{"xref table", "testfiles/testfile12.pdf", ""},
		{"xref stream", "testfiles/testfile17.pdf", ""},
		{"encrypted AES-256", "testfiles/encrypted/aes256_r5.pdf", encryptedTestPassword},
		{"encrypted RC4", "testfiles/encrypted/rc4_r3_owner.pdf", ownerTestPassword},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := OpenFileWithPassword(tc.file, tc.password)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			before := infoEntries(t, doc)

			if err := doc.SetInfo("Keywords", keywords); err != nil {
				t.Fatalf("SetInfo: %v", err)
			}
			if err := doc.SetInfo("Title", "Ünïcode Títle"); err != nil {
				t.Fatalf("SetInfo: %v", err)
			}
			doc.Sign(key, cert, pki.Chain()...).Reason("Info")

			var out bytes.Buffer
			if _, err := doc.Write(&out); err != nil {
				t.Fatalf("Write: %v", err)
			}

			signed := openBytes(t, out.Bytes(), tc.password)
			after := infoEntries(t, signed)

			if after["Keywords"] != keywords {
				t.Errorf("Keywords = %q, want %q", after["Keywords"], keywords)
			}
			if after["Title"] != "Ünïcode Títle" {
				t.Errorf("Title = %q, want %q", after["Title"], "Ünïcode Títle")
			}
			for k, v := range before {
				if k == "Keywords" || k == "Title" {
					continue
				}
				if after[k] != v {
					t.Errorf("entry %s = %q, want %q (unchanged)", k, after[k], v)
				}
			}

			vr := signed.Verify().TrustSelfSigned(true)
			if err := vr.Err(); err != nil {
				t.Fatalf("verify: %v", err)
			}
			if !vr.Valid() {
				t.Error("signature is not valid")
			}
		})
	}
}

// TestSetInfoIsSigned checks that the new /Info object lies in the signed
// bytes, so the signature covers it.
func TestSetInfoIsSigned(t *testing.T) {
	pki := testpki.NewTestPKI(t)
	pki.StartCRLServer()
	defer pki.Close()
	key, cert := pki.IssueLeaf("Info User")

	doc, err := OpenFile("testfiles/testfile12.pdf")
	if err != nil {
		t.Fatal(err)
	}
	const marker = "transaction-id-8f3a"
	if err := doc.SetInfo("Keywords", marker); err != nil {
		t.Fatal(err)
	}
	doc.Sign(key, cert, pki.Chain()...)

	var out bytes.Buffer
	if _, err := doc.Write(&out); err != nil {
		t.Fatalf("Write: %v", err)
	}

	match := byteRangePattern.FindSubmatch(out.Bytes())
	if match == nil {
		t.Fatal("no /ByteRange in output")
	}
	firstEnd, err := strconv.Atoi(string(match[1]))
	if err != nil {
		t.Fatal(err)
	}
	pos := bytes.Index(out.Bytes(), []byte(marker))
	if pos < 0 {
		t.Fatal("new Keywords value not found in output")
	}
	if pos >= firstEnd {
		t.Errorf("Keywords value at %d is outside the signed range [0, %d)", pos, firstEnd)
	}
}

func TestSetInfoSecondSignatureKeepsInfo(t *testing.T) {
	pki := testpki.NewTestPKI(t)
	pki.StartCRLServer()
	defer pki.Close()
	keyA, certA := pki.IssueLeaf("Alice")
	keyB, certB := pki.IssueLeaf("Bob")

	for _, file := range []string{"testfiles/testfile12.pdf", "testfiles/testfile17.pdf"} {
		t.Run(file, func(t *testing.T) {
			doc, err := OpenFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if err := doc.SetInfo("Keywords", "from-first-pass"); err != nil {
				t.Fatal(err)
			}
			doc.Sign(keyA, certA, pki.Chain()...)
			doc.Sign(keyB, certB, pki.Chain()...)

			var out bytes.Buffer
			if _, err := doc.Write(&out); err != nil {
				t.Fatalf("Write: %v", err)
			}

			signed := openBytes(t, out.Bytes(), "")
			if got := infoEntries(t, signed)["Keywords"]; got != "from-first-pass" {
				t.Errorf("Keywords = %q, want %q", got, "from-first-pass")
			}
			vr := signed.Verify().TrustSelfSigned(true)
			if err := vr.Err(); err != nil {
				t.Fatalf("verify: %v", err)
			}
			if vr.Count() != 2 || !vr.Valid() {
				t.Errorf("signatures = %d, valid = %v, want 2 valid", vr.Count(), vr.Valid())
			}
		})
	}
}

func TestSetInfoErrors(t *testing.T) {
	pki := testpki.NewTestPKI(t)
	pki.StartCRLServer()
	defer pki.Close()
	key, cert := pki.IssueLeaf("Info User")

	t.Run("empty key", func(t *testing.T) {
		doc, err := OpenFile("testfiles/testfile12.pdf")
		if err != nil {
			t.Fatal(err)
		}
		if err := doc.SetInfo("", "x"); err == nil {
			t.Error("SetInfo with an empty key: want error, got nil")
		}
	})

	t.Run("no signature staged", func(t *testing.T) {
		doc, err := OpenFile("testfiles/testfile12.pdf")
		if err != nil {
			t.Fatal(err)
		}
		if err := doc.SetInfo("Title", "x"); err != nil {
			t.Fatal(err)
		}
		if _, err := doc.Write(&bytes.Buffer{}); err == nil {
			t.Error("Write with SetInfo and no signature: want error, got nil")
		}
	})

	t.Run("document without Info", func(t *testing.T) {
		data := testpdf.Bytes(
			"<< /Type /Catalog /Pages 2 0 R >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>",
		)
		doc, err := Open(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		if err := doc.SetInfo("Title", "x"); err != nil {
			t.Fatal(err)
		}
		doc.Sign(key, cert, pki.Chain()...)
		if _, err := doc.Write(&bytes.Buffer{}); err == nil {
			t.Error("Write on a document without /Info: want error, got nil")
		}
	})
}
