package sign

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/digitorus/pdf"
)

// infoPDF builds a one page document whose trailer points at object 4, the /Info dictionary, with the given text.
func infoPDF(info string) []byte {
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Count 1 /Kids [ 3 0 R ] >>",
		"<< /Type /Page /MediaBox [0 0 200 200] /Parent 2 0 R >>",
		info,
	}

	var buf bytes.Buffer

	buf.WriteString("%PDF-1.4\n")

	offsets := make([]int, len(objects))
	for i, body := range objects {
		offsets[i] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", i+1, body)
	}

	xref := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", len(objects)+1)

	for _, offset := range offsets {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offset)
	}

	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R /Info 4 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xref)

	return buf.Bytes()
}

func TestSerializeCatalogEntrySelfReference(t *testing.T) {
	cases := map[string]struct {
		info    string
		wantErr bool
	}{
		"plain entries":            {info: "<< /Title (plain) /Author (a) >>"},
		"nested direct dictionary": {info: "<< /Title (plain) /Extra << /A 1 /B [ 1 2 3 ] >> >>"},
		"entry refers to itself":   {info: "<< /Title 4 0 R /Author (a) >>", wantErr: true},
		"array refers to itself":   {info: "<< /Title (t) /List [ 4 0 R ] >>", wantErr: true},
		"two references fan out":   {info: "<< /A 4 0 R /B 4 0 R >>", wantErr: true},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			raw := infoPDF(tc.info)

			reader, err := pdf.NewReader(bytes.NewReader(raw), int64(len(raw)))
			if err != nil {
				t.Fatalf("read test pdf: %v", err)
			}

			info := reader.Trailer().Key("Info")
			context := &SignContext{}

			var out bytes.Buffer

			for _, key := range info.Keys() {
				err = context.serializeCatalogEntry(&out, info.GetPtr().GetID(), info.Key(key))
				if err != nil {
					break
				}
			}

			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, want error: %v", err, tc.wantErr)
			}
		})
	}
}
