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

	// 2. Walk the page tree once (local resources)
	pages := root.Key("Pages")
	seen := make(map[pdflib.Ptr]bool)
	if ptr := pages.GetPtr(); ptr != root.GetPtr() {
		seen[ptr] = true
	}
	walkPages(pages, seen, 0, func(page pdflib.Value) {
		fonts := page.Key("Resources").Key("Font")
		for _, name := range fonts.Keys() {
			processFont(fonts.Key(name))
		}
	})

	return found, nil
}

// maxPageTreeDepth bounds the page tree walk; a conforming tree is far
// shallower.
const maxPageTreeDepth = 64

// walkPages calls fn for each page under node. It ignores /Count, which the
// file states, and walks each indirect node and /Kids array once, so a
// crafted tree can neither loop nor make it walk pages that aren't there.
func walkPages(node pdflib.Value, seen map[pdflib.Ptr]bool, depth int, fn func(pdflib.Value)) {
	switch node.Key("Type").Name() {
	case "Page":
		fn(node)
	case "Pages":
		if depth > maxPageTreeDepth {
			return
		}
		kids := node.Key("Kids")
		// An indirect /Kids array may be shared by many nodes: walk it once.
		if ptr := kids.GetPtr(); ptr != node.GetPtr() {
			if seen[ptr] {
				return
			}
			seen[ptr] = true
		}
		for i := 0; i < kids.Len(); i++ {
			kid := kids.Index(i)
			// A node written directly into the array, or a reference back
			// to the array's container, carries the array's own pointer:
			// it is taken as a page but never descended into.
			ptr := kid.GetPtr()
			if ptr == kids.GetPtr() {
				if kid.Key("Type").Name() == "Page" {
					fn(kid)
				}
				continue
			}
			if seen[ptr] {
				continue
			}
			seen[ptr] = true
			walkPages(kid, seen, depth+1, fn)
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
