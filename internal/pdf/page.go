package pdf

import (
	"fmt"

	pdflib "github.com/digitorus/pdf"
)

// CheckPageReference ensures an incremental update targets the page itself.
// An inline page shares its containing dictionary or array's object number.
func CheckPageReference(r *pdflib.Reader, page pdflib.Value, number int) error {
	obj, err := r.GetObject(page.GetPtr().GetID())
	if err != nil || obj.Key("Type").Name() != "Page" {
		return fmt.Errorf("page %d has no independent object reference", number)
	}
	return nil
}
