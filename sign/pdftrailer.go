package sign

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strconv"

	"github.com/digitorus/pdf"
)

func (context *SignContext) writeTrailer() error {
	switch context.PDFReader.XrefInformation.Type {
	case "table":
		trailer, err := context.buildTableTrailer()
		if err != nil {
			return err
		}

		if _, err := context.OutputBuffer.Write(trailer); err != nil {
			return err
		}
	case "stream":
		if _, err := context.OutputBuffer.Write([]byte("startxref\n")); err != nil {
			return err
		}
	}

	// Write the new xref start position.
	if _, err := context.OutputBuffer.Write([]byte(strconv.FormatInt(context.NewXrefStart, 10) + "\n")); err != nil {
		return err
	}

	// Write PDF ending.
	if _, err := context.OutputBuffer.Write([]byte("%%EOF\n")); err != nil {
		return err
	}

	return nil
}

// buildTableTrailer returns the trailer of the incremental update for a
// document with a classic cross-reference table, up to and including the
// startxref keyword.
//
// The entries come from the values the reader parsed, not from the text of
// the old trailer, so the spelling of the old trailer does not matter.
func (context *SignContext) buildTableTrailer() ([]byte, error) {
	old := context.PDFReader.Trailer()
	size := context.PDFReader.XrefInformation.ItemCount + int64(len(context.newXrefEntries)+1)

	var buf bytes.Buffer

	buf.WriteString("trailer\n<<\n")
	fmt.Fprintf(&buf, "    /Size %d\n", size)
	fmt.Fprintf(&buf, "    /Root %d 0 R\n", context.CatalogData.ObjectId)
	fmt.Fprintf(&buf, "    /Prev %d\n", getPrevXrefOffset(context.PDFReader))

	if id := old.Key("ID"); !id.IsNull() {
		id0 := hex.EncodeToString([]byte(id.Index(0).RawString()))
		id1 := hex.EncodeToString([]byte(id.Index(1).RawString()))
		fmt.Fprintf(&buf, "    /ID [<%s><%s>]\n", id0, id1)
	}

	// Keep the Info and Encrypt entries reachable from the latest trailer.
	for _, key := range []string{"Info", "Encrypt"} {
		value := old.Key(key)
		if value.IsNull() {
			continue
		}

		fmt.Fprintf(&buf, "    /%s ", key)
		if err := writeTrailerValue(&buf, context, value); err != nil {
			return nil, fmt.Errorf("failed to copy trailer entry /%s: %w", key, err)
		}
		buf.WriteString("\n")
	}

	buf.WriteString(">>\nstartxref\n")

	return buf.Bytes(), nil
}

// writeTrailerValue writes a trailer value as a reference when it is
// indirect, and as a direct object otherwise.
func writeTrailerValue(buf *bytes.Buffer, context *SignContext, value pdf.Value) error {
	if ptr := value.GetPtr(); ptr.GetID() != 0 {
		fmt.Fprintf(buf, "%d %d R", ptr.GetID(), ptr.GetGen())
		return nil
	}

	return context.serializeCatalogEntry(buf, 0, value)
}
