package pdf

import (
	"fmt"

	pdflib "github.com/digitorus/pdf"
)

// FontInfo contains information about a font found in the PDF.
type FontInfo struct {
	Name string
	ID   uint32
}

// ScanFonts iterates through the PDF to find existing font resources.
func ScanFonts(r *pdflib.Reader) ([]FontInfo, error) {
	if r == nil {
		return nil, nil
	}

	var found []FontInfo
	visited := make(map[uint32]bool)

	// Helper to process a font dictionary
	processFont := func(val pdflib.Value) {
		ptr := val.GetPtr()
		id := uint32(ptr.GetID())

		if visited[id] {
			return
		}
		visited[id] = true

		baseFont, err := ResolveFontName(r, id)
		if err == nil && baseFont != "" {
			found = append(found, FontInfo{Name: baseFont, ID: id})
		}
	}

	// 1. Check AcroForm Default Resources (global)
	root := r.Trailer().Key("Root")
	acroForm := root.Key("AcroForm")
	if !acroForm.IsNull() {
		dr := acroForm.Key("DR")
		if !dr.IsNull() {
			fonts := dr.Key("Font")
			if !fonts.IsNull() {
				keys := fonts.Keys()
				for _, name := range keys {
					processFont(fonts.Key(name))
				}
			}
		}
	}

	// 2. Walk the page tree (local resources). The walk is bounded by the
	// number of objects in the tree, not by the /Count read from the file.
	pages := root.Key("Pages")
	seen := make(map[pdflib.Ptr]bool)
	if ptr := pages.GetPtr(); ptr != root.GetPtr() {
		seen[ptr] = true
	}

	walkPages(pages, seen, 0, func(page pdflib.Value) {
		resources := page.Key("Resources")
		if resources.IsNull() {
			return
		}

		fonts := resources.Key("Font")
		if fonts.IsNull() {
			return
		}

		for _, name := range fonts.Keys() {
			processFont(fonts.Key(name))
		}
	})

	return found, nil
}

// maxPageTreeDepth bounds the page tree walk. A conforming tree is far
// shallower, and a crafted /Kids cycle must not recurse without end.
const maxPageTreeDepth = 64

// walkPages calls visit for every page of the tree below node, in order.
// Each indirect node is visited once, so a /Kids entry that leads back to a
// node seen before ends that branch.
func walkPages(node pdflib.Value, seen map[pdflib.Ptr]bool, depth int, visit func(pdflib.Value)) {
	switch node.Key("Type").Name() {
	case "Page":
		visit(node)
	case "Pages":
		if depth >= maxPageTreeDepth {
			return
		}

		kids := node.Key("Kids")
		if kids.Kind() != pdflib.Array {
			return
		}

		for i := 0; i < kids.Len(); i++ {
			kid := kids.Index(i)

			// A node written directly into the array carries the array's own
			// pointer, so only an indirect object identifies a node.
			if ptr := kid.GetPtr(); ptr != kids.GetPtr() {
				if seen[ptr] {
					continue
				}

				seen[ptr] = true
			}

			walkPages(kid, seen, depth+1, visit)
		}
	}
}

// ResolveFontName gets the BaseFont name from a font object ID
func ResolveFontName(r *pdflib.Reader, objID uint32) (string, error) {
	if r == nil {
		return "", fmt.Errorf("no reader available")
	}

	val, err := r.GetObject(objID)
	if err != nil {
		return "", fmt.Errorf("failed to get object %d: %w", objID, err)
	}

	if val.Kind() != pdflib.Dict && val.Kind() != pdflib.Stream {
		return "", fmt.Errorf("object %d is not a dict or stream, got %v", objID, val.Kind())
	}

	baseFontVal := val.Key("BaseFont")
	if baseFontVal.Kind() == pdflib.Name {
		return baseFontVal.Name(), nil
	}

	return "", nil
}
