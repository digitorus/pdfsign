package sign

import (
	"bytes"
	"errors"
	"fmt"
	"sort"

	"github.com/digitorus/pdf"
)

// applyInfoUpdate rewrites the document information dictionary with the
// entries of SignData.Info (ISO 32000-1 14.3.3), in the signed revision.
//
// The trailer already points at the dictionary, so replacing the object keeps
// /Info reachable. Existing entries are copied as they are, indirect values
// stay references, and only the listed keys change.
func (context *SignContext) applyInfoUpdate() error {
	if len(context.SignData.Info) == 0 {
		return nil
	}

	info := context.PDFReader.Trailer().Key("Info")
	ptr := info.GetPtr()
	if info.Kind() != pdf.Dict || ptr.GetID() == 0 {
		return errors.New("the document has no indirect /Info dictionary in its trailer")
	}
	if _, ok := context.SignData.Updates[ptr.GetID()]; ok {
		return fmt.Errorf("object %d is both the /Info dictionary and in Updates", ptr.GetID())
	}

	var buf bytes.Buffer
	buf.WriteString("<<\n")
	for _, key := range info.Keys() {
		if _, replaced := context.SignData.Info[key]; replaced {
			continue
		}
		fmt.Fprintf(&buf, "  %s ", pdfName(key))
		if err := context.serializeCatalogEntry(&buf, ptr.GetID(), info.Key(key)); err != nil {
			return fmt.Errorf("failed to copy /Info entry %q: %w", key, err)
		}
		buf.WriteString("\n")
	}

	keys := make([]string, 0, len(context.SignData.Info))
	for key := range context.SignData.Info {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if key == "" {
			return errors.New("an /Info key must not be empty")
		}
		value, err := pdfString(context.SignData.Info[key])
		if err != nil {
			return fmt.Errorf("failed to encode /Info entry %q: %w", key, err)
		}
		fmt.Fprintf(&buf, "  %s %s\n", pdfName(key), value)
	}
	buf.WriteString(">>")

	return context.UpdateObject(ptr.GetID(), buf.Bytes())
}
