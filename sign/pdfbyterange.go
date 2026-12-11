package sign

import (
	"bytes"
	"fmt"
	"strings"
)

// signatureObjectOffset returns where the signature object starts in the output buffer.
func (context *SignContext) signatureObjectOffset() (int, error) {
	for _, entry := range context.newXrefEntries {
		if entry.ID == context.SignData.objectId {
			return int(entry.Offset), nil
		}
	}

	return 0, fmt.Errorf("failed to find the signature object %d", context.SignData.objectId)
}

func (context *SignContext) updateByteRange() error {
	if _, err := context.OutputBuffer.Seek(0, 0); err != nil {
		return err
	}

	// Set ByteRangeValues by looking for the /Contents< filled with zeros
	prefix := []byte("/Contents<")
	zeros := bytes.Repeat([]byte("0"), int(context.SignatureMaxLength))
	searchToken := append(prefix, zeros...)

	// Search from the signature object only. The input document and the objects updated before the
	// signature can hold the same text, for example in a string, and must not be mistaken for it.
	searchFrom, err := context.signatureObjectOffset()
	if err != nil {
		return err
	}

	contentsIndex := bytes.Index(context.OutputBuffer.Buff.Bytes()[searchFrom:], searchToken)
	if contentsIndex == -1 {
		return fmt.Errorf("failed to find contents placeholder")
	}

	contentsIndex += searchFrom

	// Calculate ByteRangeValues
	// contentsIndex points to start of "/Contents<". The hole starts at '<', which is at index + 9
	signatureContentsStart := int64(contentsIndex) + 9
	signatureContentsEnd := signatureContentsStart + int64(context.SignatureMaxLength) + 2
	context.ByteRangeValues = []int64{
		0,
		signatureContentsStart,
		signatureContentsEnd,
		int64(context.OutputBuffer.Buff.Len()) - signatureContentsEnd,
	}

	new_byte_range := fmt.Sprintf("/ByteRange [%d %d %d %d]", context.ByteRangeValues[0], context.ByteRangeValues[1], context.ByteRangeValues[2], context.ByteRangeValues[3])

	// Make sure our ByteRange string has the same length as the placeholder.
	if len(new_byte_range) < len(signatureByteRangePlaceholder) {
		new_byte_range += strings.Repeat(" ", len(signatureByteRangePlaceholder)-len(new_byte_range))
	} else if len(new_byte_range) != len(signatureByteRangePlaceholder) {
		return fmt.Errorf("new byte range string is the same lenght as the placeholder")
	}

	// Find the placeholder in the buffer
	placeholderIndex := bytes.Index(context.OutputBuffer.Buff.Bytes()[searchFrom:], []byte(signatureByteRangePlaceholder))
	if placeholderIndex == -1 {
		return fmt.Errorf("failed to find ByteRange placeholder")
	}

	placeholderIndex += searchFrom

	// Replace the placeholder with the new byte range
	bufferBytes := context.OutputBuffer.Buff.Bytes()
	copy(bufferBytes[placeholderIndex:placeholderIndex+len(new_byte_range)], []byte(new_byte_range))

	// Rewrite the buffer with the updated bytes
	context.OutputBuffer.Buff.Reset()
	if _, err := context.OutputBuffer.Buff.Write(bufferBytes); err != nil {
		return err
	}

	return nil
}
