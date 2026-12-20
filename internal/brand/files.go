package brand

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"image/png"
	"io"
	"strings"
)

const (
	svgNS   = "http://www.w3.org/2000/svg"
	xlinkNS = "http://www.w3.org/1999/xlink"
)

// svgElements is the allowlist of a static vector logo: shapes, groups,
// gradients, clipping and text. No script, foreignObject, image, a, style,
// animation, filter or external resource can pass.
var svgElements = map[string]bool{
	"svg": true, "g": true, "path": true, "rect": true, "circle": true, "ellipse": true, "line": true,
	"polyline": true, "polygon": true, "title": true, "desc": true, "defs": true, "symbol": true, "use": true,
	"linearGradient": true, "radialGradient": true, "stop": true, "clipPath": true, "mask": true,
	"text": true, "tspan": true,
}

// checkSVG accepts a static SVG document. Brand SVGs are additionally served
// with their own `default-src 'none'; sandbox` policy and only referenced
// from <img> and <link rel="icon">, where browsers never run scripts.
func checkSVG(data []byte) error {
	if bytes.IndexByte(data, 0) >= 0 {
		return errors.New("SVG contains NUL bytes")
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	decoder.Strict = true
	depth, elements := 0, 0
	sawRoot := false
	for first := true; ; first = false {
		token, err := decoder.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("SVG is not well-formed XML: %w", err)
		}
		switch t := token.(type) {
		case xml.ProcInst:
			if t.Target != "xml" || !first {
				return errors.New("SVG processing instructions are not allowed")
			}
		case xml.Directive:
			return errors.New("SVG DOCTYPE and entity declarations are not allowed")
		case xml.StartElement:
			elements++
			if elements > 10000 {
				return errors.New("SVG has too many elements")
			}
			if depth == 0 {
				if sawRoot || t.Name.Local != "svg" {
					return errors.New("SVG must have a single <svg> root element")
				}
				sawRoot = true
				if !declaresSVG(t.Attr) {
					return errors.New("SVG root must declare xmlns=\"" + svgNS + "\"")
				}
			}
			if t.Name.Space != "" || !svgElements[t.Name.Local] {
				return fmt.Errorf("SVG element <%s> is not allowed", qualified(t.Name))
			}
			if err := checkSVGAttributes(t.Attr); err != nil {
				return err
			}
			depth++
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(t)) > 0 {
				return errors.New("SVG has text outside the root element")
			}
		}
	}
	if !sawRoot {
		return errors.New("SVG has no <svg> root element")
	}
	return nil
}

// checkSVGAttributes works on raw (unresolved) names so that a prefix cannot
// smuggle an element or attribute from another namespace.
func checkSVGAttributes(attributes []xml.Attr) error {
	for _, a := range attributes {
		name, value := qualified(a.Name), strings.ToLower(a.Value)
		switch {
		case a.Name.Space == "" && a.Name.Local == "xmlns":
			if a.Value != svgNS {
				return fmt.Errorf("SVG default namespace %q is not allowed", a.Value)
			}
			continue
		case a.Name.Space == "xmlns":
			if a.Name.Local != "xlink" || a.Value != xlinkNS {
				return fmt.Errorf("SVG namespace declaration xmlns:%s is not allowed", a.Name.Local)
			}
			continue
		case a.Name.Space != "" && a.Name.Space != "xlink" && a.Name.Space != "xml":
			return fmt.Errorf("SVG attribute %s is not allowed", name)
		case strings.HasPrefix(strings.ToLower(a.Name.Local), "on"):
			return fmt.Errorf("SVG event handler %s is not allowed", name)
		case a.Name.Local == "style":
			return errors.New("SVG style attributes are not allowed; use presentation attributes such as fill")
		case a.Name.Local == "href" && !strings.HasPrefix(a.Value, "#"):
			return fmt.Errorf("SVG %s must reference an element of the same document (#id)", name)
		}
		if strings.Contains(value, "javascript:") || strings.Contains(value, "data:") ||
			(strings.Contains(value, "url(") && !strings.Contains(value, "url(#")) {
			return fmt.Errorf("SVG attribute %s references an external resource", name)
		}
	}
	return nil
}

func declaresSVG(attributes []xml.Attr) bool {
	for _, a := range attributes {
		if a.Name.Space == "" && a.Name.Local == "xmlns" && a.Value == svgNS {
			return true
		}
	}
	return false
}

func qualified(n xml.Name) string {
	if n.Space == "" {
		return n.Local
	}
	return n.Space + ":" + n.Local
}

func checkPNG(data []byte) error {
	config, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return errors.New("not a valid PNG image")
	}
	if config.Width < 1 || config.Height < 1 || config.Width > maxPNGSide || config.Height > maxPNGSide {
		return fmt.Errorf("PNG dimensions must be between 1 and %d pixels", maxPNGSide)
	}
	return nil
}

func checkWOFF2(data []byte) error {
	if len(data) < 48 || string(data[:4]) != "wOF2" {
		return errors.New("not a WOFF2 font")
	}
	return nil
}
