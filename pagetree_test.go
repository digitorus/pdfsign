package pdfsign

import (
	"bytes"
	"io"
	"sort"
	"testing"

	"github.com/digitorus/pdfsign/internal/testpdf"
	"github.com/digitorus/pdfsign/internal/testpki"
)

// buildPageTreePDF opens a document built from the given objects, numbered
// from 1, with object 1 as the catalog.
func buildPageTreePDF(t *testing.T, objects ...string) *Document {
	t.Helper()
	b := testpdf.Bytes(objects...)
	doc, err := Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return doc
}

// TestFindPageCycle checks that the shared reader traversal
// terminates on a crafted /Kids cycle and still finds the pages it holds.
func TestFindPageCycle(t *testing.T) {
	doc := buildPageTreePDF(t,
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R 2 0 R 4 0 R] /Count 2 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
	)

	for pageNum, width := range map[int]int64{1: 100, 2: 200} {
		page := doc.Reader().Page(pageNum).V
		if got := page.Key("MediaBox").Index(2).Int64(); got != width {
			t.Errorf("Page(%d) has width %d, want %d", pageNum, got, width)
		}
	}

	if !doc.Reader().Page(3).V.IsNull() {
		t.Error("unexpected third page")
	}
}

const (
	pageTreeCatalog = "<< /Type /Catalog /Pages 2 0 R >>"
	pageTreeFont    = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
)

func pageTreeFontNames(doc *Document) []string {
	var names []string
	for _, font := range doc.Fonts() {
		names = append(names, font.Name)
	}

	return names
}

// TestOpenPageTreeCycle checks that Open returns on crafted page trees and
// still finds the fonts of the pages that can be reached.
func TestOpenPageTreeCycle(t *testing.T) {
	t.Run("self reference", func(t *testing.T) {
		doc := buildPageTreePDF(t,
			pageTreeCatalog,
			"<< /Type /Pages /Count 1 /Kids [2 0 R] >>",
		)

		if names := pageTreeFontNames(doc); len(names) != 0 {
			t.Errorf("fonts = %v, want none", names)
		}
	})

	t.Run("two node cycle", func(t *testing.T) {
		doc := buildPageTreePDF(t,
			pageTreeCatalog,
			"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
			"<< /Type /Pages /Parent 2 0 R /Count 1 /Kids [2 0 R] >>",
		)

		if names := pageTreeFontNames(doc); len(names) != 0 {
			t.Errorf("fonts = %v, want none", names)
		}
	})

	t.Run("cycle in one branch, page in another", func(t *testing.T) {
		doc := buildPageTreePDF(t,
			pageTreeCatalog,
			"<< /Type /Pages /Count 2 /Kids [2 0 R 3 0 R] >>",
			"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> >>",
			pageTreeFont,
		)

		if names := pageTreeFontNames(doc); len(names) != 1 || names[0] != "Helvetica" {
			t.Errorf("fonts = %v, want [Helvetica]", names)
		}
	})

	t.Run("nested pages nodes", func(t *testing.T) {
		doc := buildPageTreePDF(t,
			pageTreeCatalog,
			"<< /Type /Pages /Count 2 /Kids [3 0 R 4 0 R] >>",
			"<< /Type /Pages /Parent 2 0 R /Count 1 /Kids [5 0 R] >>",
			"<< /Type /Pages /Parent 2 0 R /Count 1 /Kids [6 0 R] >>",
			"<< /Type /Page /Parent 3 0 R /Resources << /Font << /F1 7 0 R >> >> >>",
			"<< /Type /Page /Parent 4 0 R /Resources << /Font << /F2 8 0 R >> >> >>",
			pageTreeFont,
			"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
		)

		names := pageTreeFontNames(doc)
		sort.Strings(names)
		if len(names) != 2 || names[0] != "Courier" || names[1] != "Helvetica" {
			t.Errorf("fonts = %v, want [Courier Helvetica]", names)
		}
	})

	t.Run("huge count", func(t *testing.T) {
		doc := buildPageTreePDF(t,
			pageTreeCatalog,
			"<< /Type /Pages /Count 2000000000 /Kids [3 0 R] >>",
			"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> >>",
			pageTreeFont,
		)

		if names := pageTreeFontNames(doc); len(names) != 1 || names[0] != "Helvetica" {
			t.Errorf("fonts = %v, want [Helvetica]", names)
		}
	})
}

// TestSignPageTreeCycle checks that a visible signature on a document with a
// crafted /Kids cycle ends instead of overflowing the stack. A stack overflow
// is fatal and cannot be recovered.
func TestSignPageTreeCycle(t *testing.T) {
	pki := testpki.NewTestPKI(t)
	pki.StartCRLServer()
	defer pki.Close()
	key, cert := pki.IssueLeaf("Cycle Tester")

	tests := []struct {
		name    string
		objects []string
		page    int
		wantErr bool
	}{
		{
			name: "self reference",
			objects: []string{
				pageTreeCatalog,
				"<< /Type /Pages /Count 1 /Kids [2 0 R] >>",
			},
			page:    1,
			wantErr: true,
		},
		{
			name: "cycle before the page",
			objects: []string{
				pageTreeCatalog,
				"<< /Type /Pages /Count 1 /Kids [2 0 R 3 0 R] >>",
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
			},
			page: 1,
		},
		{
			name: "page after the cycle is not reachable twice",
			objects: []string{
				pageTreeCatalog,
				"<< /Type /Pages /Count 1 /Kids [2 0 R 3 0 R] >>",
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
			},
			page:    2,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := buildPageTreePDF(t, tt.objects...)

			appearance := NewAppearance(100, 50)
			appearance.Text("JD")
			doc.Sign(key, cert).Reason("Test").Appearance(appearance, 10, 10).Page(tt.page)

			_, err := doc.Write(io.Discard)
			if (err != nil) != tt.wantErr {
				t.Errorf("Write error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestInitialsUseReachablePages(t *testing.T) {
	doc := buildPageTreePDF(t, pageTreeCatalog,
		"<< /Type /Pages /Count 1 /Kids [3 0 R 4 0 R] >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] >>",
	)
	pki := testpki.NewTestPKI(t)
	pki.StartCRLServer()
	defer pki.Close()
	key, cert := pki.IssueLeaf("Initials")
	app := NewAppearance(50, 20)
	app.Text("AB")
	doc.AddInitials(app).ExcludePages(1)
	doc.Sign(key, cert, pki.Chain()...)
	var out bytes.Buffer
	if _, err := doc.Write(&out); err != nil {
		t.Fatal(err)
	}
	signed, err := Open(bytes.NewReader(out.Bytes()), int64(out.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if got := signed.Reader().Page(2).V.Key("Annots").Len(); got != 1 {
		t.Errorf("second page has %d annotations, want initials", got)
	}
}
