package sign

import (
	"os"
	"testing"
	"time"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pdfsign/internal/testpdf"
)

func TestVisualSignature(t *testing.T) {
	input_file, err := os.Open("../testfiles/testfile20.pdf")
	if err != nil {
		t.Errorf("Failed to load test PDF")
		return
	}

	finfo, err := input_file.Stat()
	if err != nil {
		t.Errorf("Failed to load test PDF")
		return
	}
	size := finfo.Size()

	rdr, err := pdf.NewReader(input_file, size)
	if err != nil {
		t.Errorf("Failed to load test PDF")
		return
	}

	timezone, _ := time.LoadLocation("Europe/Tallinn")
	now := time.Date(2017, 9, 23, 14, 39, 0, 0, timezone)

	sign_data := SignData{
		Signature: SignDataSignature{
			Info: SignDataSignatureInfo{
				Name:        "John Doe",
				Location:    "Somewhere",
				Reason:      "Test",
				ContactInfo: "None",
				Date:        now,
			},
			CertType:   CertificationSignature,
			DocMDPPerm: AllowFillingExistingFormFieldsAndSignaturesPerms,
		},
	}

	sign_data.objectId = uint32(rdr.XrefInformation.ItemCount) + 3

	context := SignContext{
		PDFReader: rdr,
		InputFile: input_file,
		SignData:  sign_data,
	}

	expected_visual_signature := "<<\n  /Type /Annot\n  /Subtype /Widget\n  /Rect [0 0 0 0]\n  /P 4 0 R\n  /F 132\n  /FT /Sig\n  /T (Signature 1)\n  /V 13 0 R\n>>\n"

	visual_signature, err := context.createVisualSignature(false, 1, [4]float64{0, 0, 0, 0})
	if err != nil {
		t.Errorf("%s", err.Error())
		return
	}

	if string(visual_signature) != expected_visual_signature {
		t.Errorf("Visual signature mismatch, expected\n%q\nbut got\n%q", expected_visual_signature, visual_signature)
	}
}

func TestFindPageByNumberCycle(t *testing.T) {
	rdr := testpdf.Reader(t,
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Count 1 /Kids [2 0 R 3 0 R] >>",
		"<< /Type /Page /Parent 2 0 R >>",
	)
	pages := rdr.Trailer().Key("Root").Key("Pages")

	page, err := findPageByNumber(pages, 1)
	if err != nil {
		t.Fatalf("findPageByNumber(1): %v", err)
	}

	if got := page.GetPtr().GetID(); got != 3 {
		t.Errorf("page ID = %d, want 3", got)
	}

	if _, err := findPageByNumber(pages, 2); err == nil {
		t.Error("findPageByNumber(2): want error, got nil")
	}

	selfRef := testpdf.Reader(t,
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Count 1 /Kids [2 0 R] >>",
	)
	if _, err := findPageByNumber(selfRef.Trailer().Key("Root").Key("Pages"), 1); err == nil {
		t.Error("self reference: want error, got nil")
	}
}
