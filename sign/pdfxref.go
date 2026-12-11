package sign

import (
	"bytes"
	"fmt"
)

type xrefEntry struct {
	ID         uint32
	Offset     int64
	Generation int
	Free       bool
}

const (
	objectFooter = "\nendobj\n"
)

func (context *SignContext) getNextObjectID() uint32 {
	if context.lastXrefID == 0 {
		lastXrefID, err := context.getLastObjectIDFromXref()
		if err != nil {
			return 0
		}
		context.lastXrefID = lastXrefID
	}

	objectID := context.lastXrefID + uint32(len(context.newXrefEntries)) + 1
	return objectID
}

func (context *SignContext) AddObject(object []byte) (uint32, error) {
	if context.lastXrefID == 0 {
		lastXrefID, err := context.getLastObjectIDFromXref()
		if err != nil {
			return 0, fmt.Errorf("failed to get last object ID: %w", err)
		}
		context.lastXrefID = lastXrefID
	}

	objectID := context.lastXrefID + uint32(len(context.newXrefEntries)) + 1
	context.newXrefEntries = append(context.newXrefEntries, xrefEntry{
		ID:     objectID,
		Offset: int64(context.OutputBuffer.Buff.Len()) + 1,
	})

	err := context.WriteObject(objectID, object)
	if err != nil {
		return 0, fmt.Errorf("failed to write object: %w", err)
	}

	return objectID, nil
}

// UpdateObject writes a new version of an existing object. The new version keeps the generation number
// of the object, because the references in the document (ISO 32000-1, 7.3.10) and the xref entry have to
// match it. An object that is not in the xref table gets generation 0.
func (context *SignContext) UpdateObject(id uint32, object []byte) error {
	generation := context.objectGeneration(id)

	context.updatedXrefEntries = append(context.updatedXrefEntries, xrefEntry{
		ID:         id,
		Offset:     int64(context.OutputBuffer.Buff.Len()) + 1,
		Generation: generation,
	})

	err := context.writeObject(id, generation, object)
	if err != nil {
		return fmt.Errorf("failed to write object: %w", err)
	}

	return nil
}

// objectGeneration returns the generation number that the input document gives to object id.
func (context *SignContext) objectGeneration(id uint32) int {
	if context.PDFReader == nil {
		return 0
	}

	xref := context.PDFReader.Xref()
	if int(id) >= len(xref) {
		return 0
	}

	ptr := xref[id].Ptr()
	if ptr.GetID() != id {
		return 0
	}

	return int(ptr.GetGen())
}

// WriteObject writes a new object with generation 0.
func (context *SignContext) WriteObject(id uint32, object []byte) error {
	return context.writeObject(id, 0, object)
}

func (context *SignContext) writeObject(id uint32, generation int, object []byte) error {
	// Write the object header
	if _, err := fmt.Fprintf(context.OutputBuffer, "\n%d %d obj\n", id, generation); err != nil {
		return fmt.Errorf("failed to write object header: %w", err)
	}

	// Write the object content
	object = bytes.TrimSpace(object)
	if context.PDFReader != nil && context.PDFReader.IsEncrypted() {
		var err error
		if object, err = encryptObject(context.PDFReader, id, uint16(generation), object); err != nil {
			return fmt.Errorf("failed to encrypt object: %w", err)
		}
	}
	if _, err := context.OutputBuffer.Write(object); err != nil {
		return fmt.Errorf("failed to write object content: %w", err)
	}

	// Write the object footer
	if _, err := context.OutputBuffer.Write([]byte(objectFooter)); err != nil {
		return fmt.Errorf("failed to write object footer: %w", err)
	}

	return nil
}

// writeXref writes the cross-reference table or stream based on the PDF type.
func (context *SignContext) writeXref() error {
	if _, err := context.OutputBuffer.Write([]byte("\n")); err != nil {
		return fmt.Errorf("failed to write newline before xref: %w", err)
	}
	context.NewXrefStart = int64(context.OutputBuffer.Buff.Len())

	switch context.PDFReader.XrefInformation.Type {
	case "table":
		return context.writeIncrXrefTable()
	case "stream":
		return context.writeXrefStream()
	default:
		return fmt.Errorf("unknown xref type: %s", context.PDFReader.XrefInformation.Type)
	}
}

func (context *SignContext) getLastObjectIDFromXref() (uint32, error) {
	xref := context.PDFReader.Xref()
	if len(xref) == 0 {
		return 0, fmt.Errorf("no xref entries found")
	}

	// Find highest used object ID
	var maxID uint32
	for _, entry := range xref {
		ptr := entry.Ptr()

		// TODO: Check if in use (&& entry.offset != 0)
		if ptr.GetID() > maxID {
			maxID = ptr.GetID()
		}
	}

	return maxID + 1, nil
}
