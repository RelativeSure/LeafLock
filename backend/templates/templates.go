// Package templates holds the HTML emails, built into the binary so that they
// don't depend on the working directory or on files in the image.
package templates

import "embed"

// Emails has the files emails/<name>.html.
//
//go:embed emails/*.html
var Emails embed.FS
