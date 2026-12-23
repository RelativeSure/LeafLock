package main

import (
	"compress/gzip"
	"embed"
	"io"
	"path/filepath"
	"strings"
	"sync"

	"github.com/gofiber/fiber/v2"
	"github.com/swaggest/swgui/v5/static"
)

//go:embed docs/openapi.json
var openAPIFS embed.FS

// AdminOnlyFromEnv has been removed; admin status comes from users.is_admin.
// This function returns a handler that denies all access for backward compatibility
func AdminOnlyFromEnv() fiber.Handler {
	return func(c *fiber.Ctx) error {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
			"error": "Bootstrap admin access removed",
		})
	}
}

func swaggerJSONHandler(c *fiber.Ctx) error {
	data, err := openAPIFS.ReadFile("docs/openapi.json")
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "openapi not found"})
	}
	c.Type("json")
	return c.Send(data)
}

// The page loads its scripts from this server: the Content-Security-Policy
// allows no other origin and no inline scripts.
const swaggerPage = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8"/>
    <title>LeafLock API</title>
    <link rel="stylesheet" href="/api/v1/docs/assets/swagger-ui.css"/>
  </head>
  <body>
    <div id="swagger-ui"></div>
    <script src="/api/v1/docs/assets/swagger-ui-bundle.js"></script>
    <script src="/api/v1/docs/assets/init.js"></script>
  </body>
</html>`

// validatorUrl null: Swagger UI would send the address of the spec to
// validator.swagger.io. The interceptor lets people paste the token alone.
const swaggerInit = `SwaggerUIBundle({
  url: '/api/v1/docs/openapi.json',
  dom_id: '#swagger-ui',
  validatorUrl: null,
  requestInterceptor: (request) => {
    const token = request.headers.Authorization
    if (token && !token.startsWith('Bearer ')) request.headers.Authorization = 'Bearer ' + token
    return request
  },
})
`

func swaggerUIHandler(c *fiber.Ctx) error {
	c.Type("html")
	return c.SendString(swaggerPage)
}

// swaggerAssets holds the unpacked files of the page by name. swgui embeds
// them gzipped.
var swaggerAssets = sync.OnceValues(func() (map[string][]byte, error) {
	assets := map[string][]byte{"init.js": []byte(swaggerInit)}
	for _, name := range []string{"swagger-ui-bundle.js", "swagger-ui.css"} {
		file, err := static.FS.Open(name + ".gz")
		if err != nil {
			return nil, err
		}
		defer func() { _ = file.Close() }()
		unzip, err := gzip.NewReader(file)
		if err != nil {
			return nil, err
		}
		if assets[name], err = io.ReadAll(unzip); err != nil {
			return nil, err
		}
	}
	return assets, nil
})

func swaggerAssetHandler(c *fiber.Ctx) error {
	assets, err := swaggerAssets()
	if err != nil {
		return err
	}
	data, ok := assets[c.Params("file")]
	if !ok {
		return fiber.ErrNotFound
	}
	c.Type(strings.TrimPrefix(filepath.Ext(c.Params("file")), "."), "utf-8")
	c.Set(fiber.HeaderCacheControl, "public, max-age=3600")
	return c.Send(data)
}
