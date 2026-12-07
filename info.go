package pdfsign

import "errors"

// SetInfo stages an entry of the document information dictionary (/Info), for
// example "Title", "Author", "Subject" or "Keywords". The entry is written in
// the same revision as the first signature, so the signed bytes cover it;
// entries that are not set keep their value.
//
// The document must have an indirect /Info dictionary. Write returns an error
// when it has none, or when no signature is staged.
func (d *Document) SetInfo(key, value string) error {
	if key == "" {
		return errors.New("info key must not be empty")
	}
	if d.pendingInfo == nil {
		d.pendingInfo = make(map[string]string)
	}
	d.pendingInfo[key] = value
	return nil
}
