package httpapi

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/uttam/multitenant-user-management/internal/access"
	"github.com/uttam/multitenant-user-management/internal/auth"
)

func TestStrictManagementJSON(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name, body, content string
		want                int
	}{{"valid", `{"name":"Valid"}`, "application/json", 204}, {"malformed", "{", "application/json", 400}, {"unknown tenant selector", `{"name":"N","tenant_id":"forged"}`, "application/json", 400}, {"second JSON", `{"name":"N"} {}`, "application/json", 400}, {"oversized", strings.Repeat(" ", 16385) + `{}`, "application/json", 400}, {"wrong content", `{}`, "text/plain", 400}} {
		t.Run(tc.name, func(t *testing.T) {
			r := gin.New()
			called := false
			r.POST("/", func(c *gin.Context) {
				var req struct {
					Name string `json:"name"`
				}
				if Decode(c, &req) {
					called = true
					c.Status(204)
				}
			})
			q := httptest.NewRequest("POST", "/", strings.NewReader(tc.body))
			q.Header.Set("Content-Type", tc.content)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, q)
			if w.Code != tc.want || called != (tc.want == 204) {
				t.Fatal("strict decoder contract failed")
			}
		})
	}
}
func TestConsistentErrorsAndEmptyReplies(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{{access.ErrInvalid, 400, "invalid_request"}, {auth.ErrUnauthorized, 401, "unauthorized"}, {auth.ErrForbidden, 403, "forbidden"}, {access.ErrNotFound, 404, "not_found"}, {access.ErrConflict, 409, "conflict"}, {errors.New("secret-driver-details"), 500, "internal_error"}} {
		r := gin.New()
		r.GET("/", func(c *gin.Context) { Reply(c, nil, tc.err, 200) })
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		var v struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if json.Unmarshal(w.Body.Bytes(), &v) != nil || w.Code != tc.status || v.Error.Code != tc.code || strings.Contains(w.Body.String(), "secret") {
			t.Fatal("error/status envelope mismatch")
		}
		if tc.status == 401 && w.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Fatal("missing authentication challenge")
		}
	}
	r := gin.New()
	r.DELETE("/", func(c *gin.Context) { Reply(c, map[string]string{"ignored": "body"}, nil, 204) })
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("DELETE", "/", nil))
	if w.Code != 204 || w.Body.Len() != 0 {
		t.Fatal("204 response contains data")
	}
}
func TestPaginationHTTPBoundary(t *testing.T) {
	for _, tc := range []struct {
		query              string
		page, size, status int
	}{{"", 1, 20, 200}, {"?page=2&page_size=100", 2, 100, 200}, {"?page=0", 0, 0, 400}, {"?page_size=no", 0, 0, 400}, {"?page=no", 0, 0, 400}, {"?page=1000001", 0, 0, 400}, {"?page_size=101", 0, 0, 400}} {
		r := gin.New()
		r.GET("/", func(c *gin.Context) {
			p, n, e := Pagination(c)
			if e != nil {
				Error(c, e)
				return
			}
			if p != tc.page || n != tc.size {
				t.Error("pagination/default mismatch")
			}
			c.Status(200)
		})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", "/"+tc.query, nil))
		if w.Code != tc.status {
			t.Fatal("invalid pagination status")
		}
	}
}
