package decoyconfig

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"net/url"
	"strings"
	"unicode"
)

const (
	maxDOCXTitleLen = 256
	maxDOCXURLLen   = 2048
	maxDOCXHintLen  = 2048
)

type docxContentTypes struct {
	XMLName   xml.Name              `xml:"Types"`
	Xmlns     string                `xml:"xmlns,attr"`
	Defaults  []docxContentDefault  `xml:"Default"`
	Overrides []docxContentOverride `xml:"Override"`
}

type docxContentDefault struct {
	Extension   string `xml:"Extension,attr"`
	ContentType string `xml:"ContentType,attr"`
}

type docxContentOverride struct {
	PartName    string `xml:"PartName,attr"`
	ContentType string `xml:"ContentType,attr"`
}

type docxRelationships struct {
	XMLName       xml.Name           `xml:"Relationships"`
	Xmlns         string             `xml:"xmlns,attr"`
	Relationships []docxRelationship `xml:"Relationship"`
}

type docxRelationship struct {
	ID         string `xml:"Id,attr"`
	Type       string `xml:"Type,attr"`
	Target     string `xml:"Target,attr"`
	TargetMode string `xml:"TargetMode,attr,omitempty"`
}

type docxDocument struct {
	XMLName xml.Name `xml:"w:document"`
	XmlnsW  string   `xml:"xmlns:w,attr"`
	XmlnsR  string   `xml:"xmlns:r,attr"`
	Body    docxBody `xml:"w:body"`
}

type docxBody struct {
	Paragraphs []docxParagraph `xml:"w:p"`
	SectPr     struct{}        `xml:"w:sectPr"`
}

type docxParagraph struct {
	Runs      []docxRun      `xml:"w:r,omitempty"`
	Hyperlink *docxHyperlink `xml:"w:hyperlink,omitempty"`
}

type docxHyperlink struct {
	RelID string  `xml:"r:id,attr"`
	Run   docxRun `xml:"w:r"`
}

type docxRun struct {
	RPr  *docxRunProps `xml:"w:rPr,omitempty"`
	Text docxText      `xml:"w:t"`
}

type docxRunProps struct {
	Bold  *struct{} `xml:"w:b,omitempty"`
	Color *docxVal  `xml:"w:color,omitempty"`
}

type docxVal struct {
	Val string `xml:"w:val,attr"`
}

type docxText struct {
	Space string `xml:"xml:space,attr,omitempty"`
	Value string `xml:",chardata"`
}

// RenderCanaryDOCX builds a minimal, inert OOXML .docx document containing a
// benign internal operations note and a single external hyperlink relationship
// pointing to referenceURL. It uses only the Go standard library, emits zero
// VBA macros or executable content, XML-escapes all inputs, and rejects any
// referenceURL that is not a valid http(s):// URL free of control characters.
func RenderCanaryDOCX(title, referenceURL, hint string) ([]byte, error) {
	cleanURL, err := validateDOCXReferenceURL(referenceURL)
	if err != nil {
		return nil, err
	}
	cleanTitle, err := sanitizeDOCXText(title, maxDOCXTitleLen, false)
	if err != nil {
		return nil, err
	}
	if cleanTitle == "" {
		cleanTitle = "Internal Operations Reference"
	}
	cleanHint, err := sanitizeDOCXText(hint, maxDOCXHintLen, true)
	if err != nil {
		return nil, err
	}

	contentTypesXML, err := marshalXMLDocument(docxContentTypes{
		Xmlns: "http://schemas.openxmlformats.org/package/2006/content-types",
		Defaults: []docxContentDefault{
			{Extension: "rels", ContentType: "application/vnd.openxmlformats-package.relationships+xml"},
			{Extension: "xml", ContentType: "application/xml"},
		},
		Overrides: []docxContentOverride{
			{
				PartName:    "/word/document.xml",
				ContentType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
			},
		},
	})
	if err != nil {
		return nil, err
	}

	rootRelsXML, err := marshalXMLDocument(docxRelationships{
		Xmlns: "http://schemas.openxmlformats.org/package/2006/relationships",
		Relationships: []docxRelationship{
			{
				ID:     "rId1",
				Type:   "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument",
				Target: "word/document.xml",
			},
		},
	})
	if err != nil {
		return nil, err
	}

	docRelsXML, err := marshalXMLDocument(docxRelationships{
		Xmlns: "http://schemas.openxmlformats.org/package/2006/relationships",
		Relationships: []docxRelationship{
			{
				ID:         "rId1",
				Type:       "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
				Target:     cleanURL,
				TargetMode: "External",
			},
		},
	})
	if err != nil {
		return nil, err
	}

	paragraphs := []docxParagraph{
		{
			Runs: []docxRun{
				{
					RPr:  &docxRunProps{Bold: &struct{}{}},
					Text: docxText{Space: "preserve", Value: cleanTitle},
				},
			},
		},
		{
			Runs: []docxRun{
				{
					Text: docxText{
						Space: "preserve",
						Value: "This document contains internal operations reference details for authorized personnel.",
					},
				},
			},
		},
	}
	if cleanHint != "" {
		paragraphs = append(paragraphs, docxParagraph{
			Runs: []docxRun{
				{Text: docxText{Space: "preserve", Value: cleanHint}},
			},
		})
	}
	paragraphs = append(paragraphs, docxParagraph{
		Runs: []docxRun{
			{Text: docxText{Space: "preserve", Value: "Reference endpoint: "}},
		},
		Hyperlink: &docxHyperlink{
			RelID: "rId1",
			Run: docxRun{
				RPr:  &docxRunProps{Color: &docxVal{Val: "0563C1"}},
				Text: docxText{Space: "preserve", Value: cleanURL},
			},
		},
	})

	documentXML, err := marshalXMLDocument(docxDocument{
		XmlnsW: "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
		XmlnsR: "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
		Body:   docxBody{Paragraphs: paragraphs},
	})
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	entries := []struct {
		name string
		data []byte
	}{
		{"[Content_Types].xml", contentTypesXML},
		{"_rels/.rels", rootRelsXML},
		{"word/document.xml", documentXML},
		{"word/_rels/document.xml.rels", docRelsXML},
	}
	for _, entry := range entries {
		header := &zip.FileHeader{
			Name:   entry.name,
			Method: zip.Deflate,
		}
		writer, err := zw.CreateHeader(header)
		if err != nil {
			_ = zw.Close()
			return nil, err
		}
		if _, err := writer.Write(entry.data); err != nil {
			_ = zw.Close()
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func validateDOCXReferenceURL(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("referenceURL is required")
	}
	if len(raw) > maxDOCXURLLen {
		return "", errors.New("referenceURL exceeds maximum length")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return "", errors.New("referenceURL contains invalid control or whitespace characters")
		}
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("referenceURL is not a valid URL")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("referenceURL must use http or https scheme")
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return "", errors.New("referenceURL must include a valid host")
	}
	return raw, nil
}

func sanitizeDOCXText(raw string, maxBytes int, allowNewlines bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > maxBytes {
		return "", errors.New("docx text field exceeds maximum length")
	}
	for _, r := range trimmed {
		if r == '\t' || (allowNewlines && (r == '\n' || r == '\r')) {
			continue
		}
		if r < 0x20 || r == 0x7f || !isValidXML10Rune(r) {
			return "", errors.New("docx text field contains invalid control characters")
		}
	}
	return trimmed, nil
}

func isValidXML10Rune(r rune) bool {
	return r == 0x9 || r == 0xA || r == 0xD ||
		(r >= 0x20 && r <= 0xD7FF) ||
		(r >= 0xE000 && r <= 0xFFFD) ||
		(r >= 0x10000 && r <= 0x10FFFF)
}

func marshalXMLDocument(v any) ([]byte, error) {
	body, err := xml.Marshal(v)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(xml.Header)+len(body)+1)
	out = append(out, xml.Header...)
	out = append(out, body...)
	out = append(out, '\n')
	return out, nil
}
