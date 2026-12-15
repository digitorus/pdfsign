package pdf_test

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/pdfsign"
	"github.com/digitorus/pdfsign/internal/pdf"
	"github.com/digitorus/pdfsign/internal/testpdf"
	"github.com/digitorus/pdfsign/internal/testpki"
)

func TestScanExistingFonts(t *testing.T) {
	// Use a known test file with fonts
	file := testpki.GetTestFile("testfiles/testfile30.pdf")
	if _, err := os.Stat(file); os.IsNotExist(err) {
		t.Skip("skipping test; testfile30.pdf not found")
	}

	doc, err := pdfsign.OpenFile(file)
	if err != nil {
		t.Fatalf("Failed to open file: %v", err)
	}

	fonts := doc.Fonts()
	if fonts == nil {
		t.Fatal("Fonts() returned nil")
	}

	// testfile30.pdf is known to have fonts
	if len(fonts) == 0 {
		t.Error("Expected at least one font in testfile30.pdf, got 0")
	}

	t.Logf("Found %d existing fonts", len(fonts))
	for _, f := range fonts {
		if f.Name == "" {
			t.Error("Found font with empty name")
		}
		t.Logf(" - %s (Embedded: %v)", f.Name, f.Embedded)
	}
}

// TestScanFontsPageTree checks that the scan behind Open terminates on a
// crafted page tree and still finds the fonts its pages use.
func TestScanFontsPageTree(t *testing.T) {
	for name, tree := range map[string][]string{
		"node listed as its own kid":       {"<< /Type /Pages /Kids [2 0 R 3 0 R] /Count 1 >>"},
		"node listed as its own kid twice": {"<< /Type /Pages /Kids [2 0 R 2 0 R 3 0 R] /Count 1 >>"},
		"two nodes in a cycle": {
			"<< /Type /Pages /Kids [5 0 R 3 0 R] /Count 1 >>",
			"<< /Type /Pages /Kids [2 0 R 2 0 R] /Count 1 >>",
		},
		"indirect /Kids array listing itself": {
			"<< /Type /Pages /Kids 5 0 R /Count 1 >>",
			"[<< /Type /Pages /Kids 5 0 R >> << /Type /Pages /Kids 5 0 R >> 3 0 R]",
		},
		"direct page in /Kids":          {"<< /Type /Pages /Kids [<< /Type /Page /Resources << /Font << /F1 4 0 R >> >> >>] /Count 1 >>"},
		"inflated /Count":               {"<< /Type /Pages /Kids [3 0 R] /Count 2000000000 >>"},
		"nodes sharing one /Kids array": sharedKids(20000),
	} {
		t.Run(name, func(t *testing.T) {
			objects := []string{
				"<< /Type /Catalog /Pages 2 0 R >>",
				tree[0],
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Resources << /Font << /F1 4 0 R >> >> >>",
				"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
			}
			rdr := testpdf.Reader(t, append(objects, tree[1:]...)...)
			done := make(chan []pdf.FontInfo, 1)
			go func() {
				fonts, _ := pdf.ScanFonts(rdr)
				done <- fonts
			}()
			select {
			case fonts := <-done:
				if len(fonts) != 1 || fonts[0].Name != "Helvetica" {
					t.Errorf("ScanFonts = %v, want Helvetica", fonts)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("ScanFonts did not return")
			}
		})
	}
}

// sharedKids returns a root /Pages node (object 2) and the objects from 5 on
// for n indirect /Pages nodes that all share one /Kids array of n entries.
func sharedKids(n int) []string {
	var root strings.Builder
	root.WriteString("<< /Type /Pages /Kids [3 0 R")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&root, " %d 0 R", 6+i)
	}
	root.WriteString("] /Count 1 >>")
	tree := []string{root.String(), "[" + strings.Repeat(" 0", n) + "]"}
	for i := 0; i < n; i++ {
		tree = append(tree, "<< /Type /Pages /Kids 5 0 R >>")
	}
	return tree
}
