package pdf

import (
	"testing"

	"github.com/digitorus/pdfsign/internal/testpdf"
)

func TestFindPage(t *testing.T) {
	tests := []struct {
		name    string
		objects []string
		num     int
		wantID  uint32
	}{
		{
			name: "nested nodes",
			objects: []string{
				"<< /Type /Catalog /Pages 2 0 R >>",
				"<< /Type /Pages /Count 2 /Kids [3 0 R 4 0 R] >>",
				"<< /Type /Pages /Parent 2 0 R /Count 1 /Kids [5 0 R] >>",
				"<< /Type /Pages /Parent 2 0 R /Count 1 /Kids [6 0 R] >>",
				"<< /Type /Page /Parent 3 0 R >>",
				"<< /Type /Page /Parent 4 0 R >>",
			},
			num:    2,
			wantID: 6,
		},
		{
			name: "self reference",
			objects: []string{
				"<< /Type /Catalog /Pages 2 0 R >>",
				"<< /Type /Pages /Count 1 /Kids [2 0 R] >>",
			},
			num: 1,
		},
		{
			name: "two node cycle",
			objects: []string{
				"<< /Type /Catalog /Pages 2 0 R >>",
				"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
				"<< /Type /Pages /Parent 2 0 R /Count 1 /Kids [2 0 R] >>",
			},
			num: 1,
		},
		{
			name: "cycle then page",
			objects: []string{
				"<< /Type /Catalog /Pages 2 0 R >>",
				"<< /Type /Pages /Count 1 /Kids [2 0 R 3 0 R] >>",
				"<< /Type /Page /Parent 2 0 R >>",
			},
			num:    1,
			wantID: 3,
		},
		{
			name: "page past the end",
			objects: []string{
				"<< /Type /Catalog /Pages 2 0 R >>",
				"<< /Type /Pages /Count 2000000000 /Kids [3 0 R] >>",
				"<< /Type /Page /Parent 2 0 R >>",
			},
			num: 2,
		},
		{
			name: "page number zero",
			objects: []string{
				"<< /Type /Catalog /Pages 2 0 R >>",
				"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
				"<< /Type /Page /Parent 2 0 R >>",
			},
			num: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rdr := testpdf.Reader(t, tt.objects...)

			page := rdr.Page(tt.num).V
			ok := !page.IsNull()
			if ok != (tt.wantID != 0) {
				t.Fatalf("ok = %v, want %v", ok, tt.wantID != 0)
			}

			if ok {
				if got := page.GetPtr().GetID(); got != tt.wantID {
					t.Errorf("page ID = %d, want %d", got, tt.wantID)
				}
			}
		})
	}
}

func TestExtractPageAsXObjectCycle(t *testing.T) {
	data := testpdf.Bytes(
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Count 1 /Kids [2 0 R] >>",
	)

	if _, _, err := ExtractPageAsXObject(data, 1); err == nil {
		t.Error("want error, got nil")
	}
}

func TestExtractPageBeyondDeclaredCount(t *testing.T) {
	data := testpdf.Bytes(
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Count 1 /Kids [3 0 R 4 0 R] >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] >>",
	)
	_, box, err := ExtractPageAsXObject(data, 2)
	if err != nil || box[2] != 300 {
		t.Fatalf("page 2 box %v, error %v", box, err)
	}
}

func TestInlinePageCannotBeUpdated(t *testing.T) {
	r := testpdf.Reader(t, "<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Count 1 /Kids [<< /Type /Page >>] >>")
	page := r.Page(1).V
	if page.IsNull() || CheckPageReference(r, page, 1) == nil {
		t.Fatal("expected a readable page without an independent reference")
	}
}
