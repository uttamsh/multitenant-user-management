package server

import (
	"encoding/json"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	swaggerFiles "github.com/swaggo/files"
	ginSwagger "github.com/swaggo/gin-swagger"
	"github.com/swaggo/swag"
	_ "github.com/uttam/multitenant-user-management/docs/platformswagger"
	_ "github.com/uttam/multitenant-user-management/docs/swagger"
)

type swaggerRegistrar struct{ enabled, platform bool }

// The default documentation keeps the baseline 30 operations. Conditional
// platform/onboarding routes appear only in an explicitly enabled bundle.
func NewSwagger(enabled bool, platform ...bool) Registrar {
	return swaggerRegistrar{enabled: enabled, platform: len(platform) == 1 && platform[0]}
}

var mergeOnce sync.Once
var combinedDocument string

type combinedSwagger struct{}

func (combinedSwagger) ReadDoc() string { return combinedDocument }
func platformDocumentation() {
	mergeOnce.Do(func() {
		baseline, err := swag.ReadDoc("swagger")
		if err != nil {
			return
		}
		extension, err := swag.ReadDoc("platform")
		if err != nil {
			return
		}
		// Namespace all extension models, including names shared by tenant and
		// platform auth. Their identical Go package short names are not a security context.
		extension = strings.ReplaceAll(extension, "#/definitions/", "#/definitions/platform.")
		var base, extra map[string]json.RawMessage
		if json.Unmarshal([]byte(baseline), &base) != nil || json.Unmarshal([]byte(extension), &extra) != nil {
			return
		}
		for _, key := range []string{"paths", "definitions", "securityDefinitions"} {
			a, b := map[string]json.RawMessage{}, map[string]json.RawMessage{}
			if json.Unmarshal(base[key], &a) != nil || json.Unmarshal(extra[key], &b) != nil {
				return
			}
			for name, value := range b {
				if key == "definitions" {
					name = "platform." + name
				}
				if _, exists := a[name]; !exists {
					a[name] = value
				}
			}
			base[key], err = json.Marshal(a)
			if err != nil {
				return
			}
		}
		raw, err := json.Marshal(base)
		if err != nil {
			return
		}
		combinedDocument = string(raw)
		swag.Register("platform-combined", combinedSwagger{})
	})
}
func (s swaggerRegistrar) Register(r *gin.Engine) {
	if !s.enabled {
		return
	}
	instance := "swagger"
	if s.platform {
		platformDocumentation()
		if combinedDocument == "" {
			panic("controlled platform Swagger composition unavailable")
		}
		instance = "platform-combined"
	}
	r.GET("/swagger/*any", ginSwagger.WrapHandler(swaggerFiles.Handler, ginSwagger.URL("doc.json"), ginSwagger.InstanceName(instance), ginSwagger.PersistAuthorization(false), ginSwagger.DocExpansion("none")))
}
